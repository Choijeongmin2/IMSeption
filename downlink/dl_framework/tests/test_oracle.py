import gzip
import re
import unittest

import yaml
from pathlib import Path
from unittest.mock import patch

from dl_framework.lib import capture, oracle, runner
from dl_framework.lib.capture import deduplicate_messages, parse_tshark_json
from dl_framework.lib.oracle import (analyze as _analyze, is_deregistration,
                                  registers_from_pcscf_log, ue_leg_messages, _has_auth_response)


def suite_case(case_id):
    """The shipped case with this id, as the runner resolves one before a run."""
    for name in ("minimum", "sms"):
        document = yaml.safe_load(Path(f"dl_framework/suites/{name}.yaml").read_text(encoding="utf-8"))
        for case in document["cases"]:
            if case["id"] == case_id:
                return case
    return None


def analyze(case_id, messages, *args, **kwargs):
    """Default synthetic SIP exchanges to the UE leg; explicit hops stay explicit."""
    for message in messages or []:
        if message.get("marker") or message.get("src") or message.get("dst"):
            continue
        if message.get("status") is not None:
            message.update(src="10.45.0.1", dst="10.45.0.2")
        elif message.get("method"):
            message.update(src="10.45.0.2", dst="10.45.0.1")
    kwargs.setdefault("tested_case", suite_case(case_id))
    return _analyze(messages, *args, **kwargs)


def esp_marker(spi="0x07d2", time=1.5):
    return {"esp": True, "esp_spi": spi, "src": "10.45.0.2", "dst": "10.45.0.1",
            "time": time, "transport": "esp"}


def registration_messages(call_id="call-1", server_pair=("aes-cbc", "hmac-sha-1-96")):
    return [
        {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": call_id,
         "from": "<sip:450080000012345@example>", "src": "10.45.0.2", "src_port": 5062,
         "headers": {"Security-Client": "ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96; port-c=5062; port-s=5063",
                     "Require": "sec-agree"}},
        {"status": 401, "cseq": 1, "cseq_method": "REGISTER", "call_id": call_id,
         "src": "10.45.0.1", "dst": "10.45.0.2",
         "headers": {"WWW-Authenticate": 'Digest realm="ims", nonce="n", algorithm=AKAv1-MD5',
                     "Security-Server": (f"ipsec-3gpp; spi-s=2002; ealg={server_pair[0]}; "
                                         f"alg={server_pair[1]}")}},
        {"method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": call_id,
         "from": "<sip:450080000012345@example>", "src": "10.45.0.2", "src_port": 5062,
         "headers": {"Authorization": 'Digest username="u", response="digest", algorithm=AKAv1-MD5',
                     "Security-Verify": "ipsec-3gpp; spi-c=1001; spi-s=2002; ealg=aes-cbc; alg=hmac-sha-1-96"}},
        {"status": 200, "cseq": 2, "cseq_method": "REGISTER", "call_id": call_id,
         "src": "10.45.0.1", "dst": "10.45.0.2", "headers": {}},
    ]


def xfrm_snapshots(ealg="cbc(aes)", alg="hmac(sha1)"):
    with Path("dl_framework/tests/fixtures/xfrm_real.txt").open("r", encoding="utf-8", newline="") as fixture:
        state = fixture.read()
    return state.replace("ecb(cipher_null)", ealg).replace("hmac(sha1)", alg)


def leading_deregister():
    return {
        "method": "REGISTER", "cseq": 7, "cseq_method": "REGISTER", "call_id": "old-call",
        "from": "<sip:450080000012345@example>", "src": "10.45.0.2", "src_port": 5062,
        "via_esp": True,
        "headers": {
            "Expires": "0", "Contact": "<sip:450080000012345@10.45.0.2:5062>;expires=0",
            "Security-Client": "ipsec-3gpp; port-c=5062", "Security-Verify": "ipsec-3gpp",
            "Authorization": 'Digest response="old"',
        },
    }


def deregister_log():
    return (
        '[imseption] REGISTER attempt=0 source=10.45.0.2 port=5062 call-id=old-call cseq=7 '
        '| Expires=0 | Contact=<sip:450080000012345@10.45.0.2:5062>;expires=0 '
        '| Security-Client=ipsec-3gpp; port-c=5062 | Security-Verify=ipsec-3gpp '
        '| Authorization=Digest response="old"\n'
    )


def normal_registration_log(second_port=5062):
    return (
        '[imseption] REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1 '
        '| Expires=<null> | Contact=<sip:450080000012345@10.45.0.2:5062> '
        '| Security-Client=ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96; port-c=5062; port-s=5063 '
        '| Security-Verify=<null> | Authorization=<null>\n'
        f'[imseption] REGISTER attempt=2 source=10.45.0.2 port={second_port} call-id=call-1 cseq=2 '
        '| Expires=<null> | Contact=<sip:450080000012345@10.45.0.2:5062> '
        '| Security-Client=<null> | Security-Verify=ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96 '
        '| Authorization=Digest response="digest"\n'
        '[imseption] reply status=401 call-id=call-1 cseq=1\n'
        '[imseption] reply status=200 call-id=call-1 cseq=2\n'
    )


def with_real_timestamps(log):
    timestamps = {
        "REGISTER attempt=1": "1760861234.012345",
        "reply status=401": "1760861234.112345",
        "REGISTER attempt=2": "1760861234.212345",
        "reply status=200": "1760861234.312345",
    }
    return "\n".join(
        f"[imseption] ts={timestamp} {line.split('[imseption] ', 1)[1]}"
        for line in log.splitlines()
        for marker, timestamp in timestamps.items()
        if marker in line
    )


class TestOracle(unittest.TestCase):
    def test_forced_algorithm_mismatch_outcomes_and_offer_control(self):
        messages = registration_messages(server_pair=("aes-cbc", "hmac-md5-96"))
        facts, classification = analyze("ipsec_aes_md5", messages[:2], xfrm_snapshots())
        self.assertFalse(facts["forced_matches_offer"])
        self.assertEqual(classification, "safe")

        vulnerable = registration_messages(server_pair=("aes-cbc", "hmac-md5-96"))[:2] + [{
            "method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": "call-1",
            "src": "10.45.0.2", "dst": "10.45.0.1", "src_port": 5060, "headers": {},
        }]
        facts, classification = analyze("ipsec_aes_md5", vulnerable, xfrm_snapshots())
        self.assertTrue(facts["forced_plain_fallback"])
        self.assertEqual(classification, "vulnerable")

        weak = messages[:2] + [esp_marker()]
        facts, classification = analyze("ipsec_aes_md5", weak, xfrm_snapshots())
        self.assertTrue(facts["forced_algorithm_accepted"])
        self.assertIn("ue_esp_on_forced_sa_undecryptable",
                      facts["forced_algorithm_acceptance_evidence"])
        self.assertEqual(classification, "weak")

        failure_case = messages[:2] + [esp_marker()]
        baseline = _sa_block(2002, "10.45.0.2", "10.45.0.1", 0) + (
            "\tstats:\n\t  replay-window 32 replay 0 failed 0\n")
        after = _sa_block(2002, "10.45.0.2", "10.45.0.1", 0) + (
            "\tstats:\n\t  replay-window 32 replay 0 failed 3\n")
        facts, classification = analyze(
            "ipsec_aes_md5", failure_case,
            f"===== baseline =====\n{baseline}===== after =====\n{after}",
        )
        self.assertTrue(facts["xfrm_failure_counter_increased"])
        self.assertEqual(facts["xfrm_failure_increased_spis"], ["0x000007d2"])
        self.assertIn("xfrm_failed_counter_increased_on_forced_spi",
                      facts["forced_algorithm_acceptance_evidence"])
        self.assertEqual(classification, "weak")

        self.assertEqual(analyze("ipsec_aes_md5", [], capture_missing=True)[1], "inconclusive")
        control, _ = analyze("ipsec_aes_sha1", registration_messages(), xfrm_snapshots())
        self.assertTrue(control["forced_matches_offer"])

    def test_ealg_only_mismatch_is_weak_from_forced_spi_even_without_counter(self):
        challenge = registration_messages(server_pair=("des-ede3-cbc", "hmac-sha-1-96"))[:2]
        facts, classification = analyze("ipsec_3des_sha1", challenge + [esp_marker()], xfrm="")
        self.assertTrue(facts["forced_values_on_wire"])
        self.assertTrue(facts["forced_ue_esp_on_spi_s"])
        self.assertFalse(facts["xfrm_failure_stats_available"])
        self.assertEqual(classification, "weak")

    def test_failed_counter_can_increase_without_byte_growth(self):
        challenge = registration_messages(server_pair=("aes-cbc", "hmac-md5-96"))[:2]
        before = _sa_block(2002, "10.45.0.2", "10.45.0.1", 0) + (
            "\tstats:\n\t  replay-window 32 replay 0 failed 0\n")
        after = _sa_block(2002, "10.45.0.2", "10.45.0.1", 0) + (
            "\tstats:\n\t  replay-window 32 replay 0 failed 3\n")
        facts, classification = analyze(
            "ipsec_aes_md5", challenge + [esp_marker()],
            f"===== baseline =====\n{before}===== after =====\n{after}",
        )
        self.assertTrue(facts["forced_failure_counter_increased"])
        self.assertEqual(facts["xfrm_failure_increased_spis"], ["0x000007d2"])
        self.assertEqual(classification, "weak")

    def test_new_sa_failure_counter_uses_zero_baseline(self):
        challenge = registration_messages(server_pair=("aes-cbc", "hmac-md5-96"))[:2]
        first_sighting = _sa_block(2002, "10.45.0.2", "10.45.0.1", 0) + (
            "\tstats:\n\t  replay-window 32 replay 0 failed 3\n")
        facts, classification = analyze(
            "ipsec_aes_md5", challenge + [esp_marker()],
            f"===== no-sas =====\n===== first-sighting =====\n{first_sighting}",
        )
        self.assertTrue(facts["forced_failure_counter_increased"])
        self.assertEqual(facts["xfrm_failure_increased_spis"], ["0x000007d2"])
        self.assertEqual(classification, "weak")

    def test_review_security_verify_echo_with_decrypted_log_is_not_weak(self):
        messages = registration_messages(server_pair=("aes-cbc", "hmac-md5-96"))
        messages[2]["via_esp"] = True
        pcscf_log = (
            '[imseption] REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1 '
            '| Expires=600000 | Contact=<sip:ue@10.45.0.2:5062> '
            '| Security-Client=ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96; port-c=5062 '
            '| Security-Verify=<null> | Authorization=<null>\n'
            '[imseption] reply status=401 call-id=call-1 cseq=1\n'
            '[imseption] REGISTER attempt=2 source=10.45.0.2 port=5062 call-id=call-1 cseq=2 '
            '| Expires=600000 | Contact=<sip:ue@10.45.0.2:5062> '
            '| Security-Client=<null> | Security-Verify=ipsec-3gpp; ealg=aes-cbc; alg=hmac-md5-96 '
            '| Authorization=Digest response="digest"\n'
        )
        before = _sa_block(2002, "10.45.0.2", "10.45.0.1", 0) + (
            "\tstats:\n\t  replay-window 32 replay 0 failed 0\n")
        after = _sa_block(2002, "10.45.0.2", "10.45.0.1", 940) + (
            "\tstats:\n\t  replay-window 32 replay 0 failed 0\n")
        facts, classification = analyze(
            "ipsec_aes_md5", messages + [esp_marker()],
            f"===== baseline =====\n{before}===== after =====\n{after}", pcscf_log=pcscf_log,
        )
        self.assertTrue(facts["pcscf_logged_second_register"])
        self.assertFalse(facts["forced_algorithm_accepted"])
        self.assertNotIn("security_verify_echo", facts["forced_algorithm_acceptance_evidence"])
        self.assertNotEqual(classification, "weak")

    def test_unmodified_401_is_inconclusive_as_mutation_not_applied(self):
        messages = registration_messages() + [esp_marker()]
        facts, classification = analyze("ipsec_aes_md5", messages, xfrm_snapshots())
        self.assertFalse(facts["forced_values_on_wire"])
        self.assertEqual(facts["inconclusive_reason"], "mutation_not_applied")
        self.assertEqual(classification, "inconclusive")

    def test_null_ealg_defaults_to_null_and_merges_log_header_lines(self):
        challenge = registration_messages(server_pair=("null", "hmac-sha-1-96"))[:2]
        challenge[0]["headers"]["Security-Client"] = "ipsec-3gpp; alg=hmac-sha-1-96; port-c=5062"
        facts, _ = analyze("ipsec_null_sha1", challenge, xfrm="")
        self.assertTrue(facts["forced_matches_offer"])
        self.assertEqual(facts["first_register_security_client_ealg"], ["null"])
        self.assertEqual(facts["first_register_security_client_pairs"], [["null", "hmac-sha-1-96"]])

        log = (
            '[imseption] REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=log-offers cseq=1 '
            '| Expires=600000 | Contact=<sip:ue@10.45.0.2:5062> '
            '| Security-Client=ipsec-3gpp; alg=hmac-sha-1-96; port-c=5062 '
            '| Security-Client=ipsec-3gpp; ealg=des-ede3-cbc; alg=hmac-md5-96 '
            '| Security-Verify=<null> | Authorization=<null>\n'
        )
        log_challenge = registration_messages(call_id="log-offers", server_pair=("des-ede3-cbc", "hmac-sha-1-96"))[1]
        facts, _ = analyze("ipsec_3des_sha1", [log_challenge], xfrm="", pcscf_log=log)
        self.assertEqual(facts["first_register_security_client_pairs"], [
            ["null", "hmac-sha-1-96"], ["des-ede3-cbc", "hmac-md5-96"],
        ])

    def test_null_preference_is_applicable_when_offer_omits_ealg(self):
        messages = registration_messages()
        messages[0]["headers"]["Security-Client"] = "ipsec-3gpp; alg=hmac-sha-1-96"
        case = {"id": "ipsec_preference_null_sha1", "sa": {
            "preferred_ealg": "null", "preferred_alg": "hmac-sha-1-96",
        }}
        facts, classification = analyze(case["id"], messages, xfrm_snapshots(), tested_case=case)
        self.assertEqual(facts["not_applicable_reason"], "")
        self.assertNotEqual(classification, "not_applicable")

    def test_offered_minimum_pair_run_as_preference_is_not_a_control(self):
        case = {"id": "ipsec_aes_sha1", "sa": {"preferred_ealg": "aes-cbc", "preferred_alg": "hmac-sha-1-96"}}
        facts, classification = analyze(case["id"], registration_messages(), xfrm_snapshots(), tested_case=case)
        self.assertEqual(facts["ipsec_mode"], "preference")
        self.assertIsNone(facts["forced_ealg"])
        self.assertFalse(facts["forced_matches_offer"])
        self.assertEqual(classification, "safe")

        messages = registration_messages(server_pair=("aes-cbc", "hmac-md5-96"))
        messages[0]["headers"]["Security-Client"] = "ipsec-3gpp; ealg=aes-cbc; alg=hmac-md5-96; port-c=5062; port-s=5063"
        messages[2]["headers"]["Security-Verify"] = "ipsec-3gpp; spi-c=1001; spi-s=2002; ealg=aes-cbc; alg=hmac-md5-96"
        case = {"id": "ipsec_aes_md5", "sa": {"preferred_ealg": "aes-cbc", "preferred_alg": "hmac-md5-96"}}
        facts, classification = analyze(case["id"], messages, xfrm_snapshots(alg="hmac(md5)"), tested_case=case)
        self.assertEqual(classification, "weak")

    def test_preference_not_on_the_401_is_inconclusive(self):
        case = {"id": "ipsec_aes_md5", "sa": {"preferred_ealg": "aes-cbc", "preferred_alg": "hmac-md5-96"}}
        messages = registration_messages()
        messages[0]["headers"]["Security-Client"] += ", ipsec-3gpp; ealg=aes-cbc; alg=hmac-md5-96"
        facts, classification = analyze(case["id"], messages, xfrm_snapshots(), tested_case=case)
        self.assertEqual(facts["inconclusive_reason"], "preference_not_applied")
        self.assertEqual(classification, "inconclusive")

    def test_forced_mismatch_records_mismatch_mode(self):
        case = {"id": "ipsec_3des_md5", "headers": [
            {"param": {"hf": "Security-Server", "name": "ealg", "value": "des-ede3-cbc"}},
            {"param": {"hf": "Security-Server", "name": "alg", "value": "hmac-md5-96"}}]}
        messages = registration_messages(server_pair=("des-ede3-cbc", "hmac-md5-96"))[:2]
        facts, _ = analyze(case["id"], messages, xfrm_snapshots(), tested_case=case)
        self.assertEqual(facts["ipsec_mode"], "mismatch")

    def test_preference_case_is_not_applicable_when_ue_did_not_offer_pair(self):
        case = {"id": "ipsec_preference_3des_md5", "sa": {
            "preferred_ealg": "des-ede3-cbc", "preferred_alg": "hmac-md5-96",
        }}
        facts, classification = analyze(case["id"], registration_messages(), xfrm_snapshots(), tested_case=case)
        self.assertEqual(classification, "inconclusive")
        self.assertEqual(facts["not_applicable_reason"], "requested_sa_algorithm_not_offered")

    def test_algorithm_offer_control_requires_the_pair_from_one_offer(self):
        messages = registration_messages(server_pair=("aes-cbc", "hmac-md5-96"))
        messages[0]["headers"]["Security-Client"] = (
            "ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96, "
            "ipsec-3gpp; ealg=null; alg=hmac-md5-96"
        )
        facts, classification = analyze("ipsec_aes_md5", messages[:2], xfrm_snapshots())
        self.assertFalse(facts["forced_matches_offer"])
        self.assertEqual(facts["first_register_security_client_pairs"], [
            ["aes-cbc", "hmac-sha-1-96"], ["null", "hmac-md5-96"],
        ])
        self.assertEqual(classification, "safe")

    def test_normal_registration(self):
        facts, classification = analyze("ipsec_aes_sha1", registration_messages(), xfrm_snapshots())
        self.assertTrue(facts["first_register_seen"])
        self.assertEqual(facts["first_register_security_client_ealg"], ["aes-cbc"])
        self.assertEqual(facts["first_register_security_client_alg"], ["hmac-sha-1-96"])
        self.assertTrue(facts["first_register_has_sec_agree"])
        self.assertEqual(facts["first_register_final_response"], 401)
        self.assertTrue(facts["has_200_ok"])
        self.assertTrue(facts["saw_401_before_first_200"])
        self.assertTrue(facts["second_register_seen"])
        self.assertTrue(facts["second_register_has_security_verify"])
        self.assertFalse(facts["second_register_over_esp"])
        self.assertEqual(facts["second_register_plain_port"], 5062)
        self.assertTrue(facts["xfrm_sa_present"])
        self.assertEqual(facts["ealg_in_2nd_register"], "aes-cbc")
        self.assertEqual(facts["alg_in_2nd_register"], "hmac-sha-1-96")
        self.assertEqual(facts["auth_algo_in_2nd_register"], "AKAv1-MD5")
        self.assertEqual(classification, "safe")

        encrypted = registration_messages()[:2] + registration_messages()[3:]
        pcscf_log = (
            '[imseption] REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1 '
            '| Security-Client=ipsec-3gpp; ealg=aes-cbc | Security-Verify=<null> | Authorization=<null>\n'
            '[imseption] REGISTER attempt=2 source=10.45.0.2 port=5062 call-id=call-1 cseq=2 '
            '| Security-Client=<null> | Security-Verify=ipsec-3gpp; spi-c=1001; spi-s=2002; ealg=aes-cbc; alg=hmac-sha-1-96 '
            '| Authorization=Digest response="digest"'
        )
        encrypted_facts, _ = analyze("ipsec_aes_sha1", encrypted + [esp_marker()],
                                     xfrm_snapshots(), pcscf_log=pcscf_log)
        self.assertTrue(encrypted_facts["second_register_seen"])
        self.assertTrue(encrypted_facts["second_register_has_security_verify"])
        self.assertTrue(encrypted_facts["second_register_over_esp"])

    def test_deregister_before_registration_is_ignored_in_pcap_and_log(self):
        messages = [leading_deregister(), *registration_messages()]
        log = deregister_log() + normal_registration_log()
        self.assertEqual(len(registers_from_pcscf_log(log)), 2)

        facts, _ = analyze("sanity", messages, xfrm_snapshots(), pcscf_log=log)
        self.assertTrue(all(runner._sanity_checks(messages, facts, xfrm_snapshots(), True).values()))

        plaintext = registration_messages()
        plaintext[2]["via_esp"] = False
        plaintext[2]["src_port"] = 5060
        plaintext[2]["headers"].pop("Security-Verify")
        _, classification = analyze(
            "no_ipsec_register", [leading_deregister(), *plaintext], xfrm_snapshots(),
            pcscf_log=deregister_log() + normal_registration_log(second_port=5060),
        )
        self.assertEqual(classification, "vulnerable")

        subscribed = [*registration_messages(), {
            "method": "SUBSCRIBE", "cseq": 1, "cseq_method": "SUBSCRIBE", "call_id": "sub-1", "headers": {},
        }]
        _, classification = analyze(
            "200_before_401", [leading_deregister(), *subscribed], xfrm_snapshots(),
            pcscf_log=deregister_log() + normal_registration_log(),
        )
        self.assertEqual(classification, "safe")

    def test_wait_paths_ignore_leading_deregister(self):
        messages = [
            leading_deregister(),
            {"status": 200, "cseq": 7, "cseq_method": "REGISTER", "call_id": "old-call", "headers": {}},
            registration_messages()[0],
        ]
        with patch("dl_framework.lib.capture.extract_sip", return_value=[leading_deregister()]), \
                patch("dl_framework.lib.capture.time.monotonic", side_effect=[0, 0, 1, 1]):
            triggered = capture.wait_for_trigger(
                "unused.pcap", 0.5, sleep=lambda _: None,
                log_trigger=lambda: bool(registers_from_pcscf_log(deregister_log())),
            )
        self.assertEqual(triggered, [])

        with patch("dl_framework.lib.runner.capture.extract_sip", return_value=messages), \
                patch("dl_framework.lib.runner.time.monotonic", side_effect=[0, 0, 1, 1]):
            waited = []
            result = runner._wait_complete("unused.pcap", messages, 0.5,
                                           sleep=lambda delay: waited.append(delay))
        self.assertTrue(waited)
        self.assertEqual(len([m for m in result if m.get("method") == "REGISTER"
                              and not is_deregistration(m)]), 1)

    def test_wait_complete_accepts_pcscf_log_200_for_authenticated_cseq(self):
        messages = registration_messages()[:3]
        pcscf_log = (
            '[imseption] reply status=200 call-id=call-1 cseq=2\n'
        )
        with patch("dl_framework.lib.runner.capture.extract_sip", return_value=messages), \
                patch("dl_framework.lib.runner.time.monotonic", side_effect=[0, 0]):
            waited = []
            result = runner._wait_complete("unused.pcap", messages, 1.0, sleep=waited.append,
                                           pcscf_log=pcscf_log)
        self.assertEqual(waited, [])
        self.assertEqual(result, messages)

    def test_wait_complete_stops_on_registered_state_traffic_after_200(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "early",
             "src": "10.45.0.2", "headers": {}},
            {"status": 200, "cseq": 1, "cseq_method": "REGISTER", "call_id": "early",
             "src": "10.45.0.1", "dst": "10.45.0.2", "headers": {}},
            {"method": "SUBSCRIBE", "cseq": 1, "cseq_method": "SUBSCRIBE", "call_id": "sub",
             "src": "10.45.0.2", "dst": "10.45.0.1", "headers": {}},
        ]
        now = [0.0]
        def monotonic():
            now[0] += 0.1
            return now[0]
        with patch("dl_framework.lib.runner.capture.extract_sip", return_value=messages), \
                patch("dl_framework.lib.runner.time.monotonic", side_effect=monotonic):
            result = runner._wait_complete("unused.pcap", messages, 5, sleep=lambda delay: None)
        self.assertEqual(result, messages)
        self.assertLess(now[0], 1)

    def test_wait_complete_gives_200_without_traffic_two_second_grace(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "early",
             "src": "10.45.0.2", "headers": {}},
            {"status": 200, "cseq": 1, "cseq_method": "REGISTER", "call_id": "early",
             "src": "10.45.0.1", "dst": "10.45.0.2", "headers": {}},
        ]
        now = [0.0]
        def monotonic():
            now[0] += 0.1
            return now[0]
        def sleep(delay):
            now[0] += delay
        with patch("dl_framework.lib.runner.capture.extract_sip", return_value=messages), \
                patch("dl_framework.lib.runner.time.monotonic", side_effect=monotonic):
            runner._wait_complete("unused.pcap", messages, 5, sleep=sleep)
        self.assertGreaterEqual(now[0], 2)
        self.assertLess(now[0], 5)

    def test_wait_complete_does_not_early_stop_for_send_message_cases(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "early",
             "src": "10.45.0.2", "headers": {}},
            {"status": 200, "cseq": 1, "cseq_method": "REGISTER", "call_id": "early",
             "src": "10.45.0.1", "dst": "10.45.0.2", "headers": {}},
            {"method": "SUBSCRIBE", "cseq": 1, "cseq_method": "SUBSCRIBE", "call_id": "sub",
             "src": "10.45.0.2", "dst": "10.45.0.1", "headers": {}},
        ]
        now = [0.0]
        def monotonic():
            now[0] += 0.1
            return now[0]
        def sleep(delay):
            now[0] += delay
        with patch("dl_framework.lib.runner.capture.extract_sip", return_value=messages), \
                patch("dl_framework.lib.runner.time.monotonic", side_effect=monotonic):
            runner._wait_complete("unused.pcap", messages, 3, sleep=sleep, allow_registered_early=False)
        self.assertGreaterEqual(now[0], 3)

    def test_compliant_retry_after_406_may_reoffer_security_client_on_5060(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "retry",
             "from": "<sip:ue@example>", "src": "10.45.0.2", "src_port": 5060,
             "headers": {"Security-Client": "ipsec-3gpp; port-c=5062", "Require": "sec-agree"}},
            {"status": 406, "cseq": 1, "cseq_method": "REGISTER", "call_id": "retry", "headers": {}},
            {"method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": "retry",
             "from": "<sip:ue@example>", "src": "10.45.0.2", "src_port": 5060,
             "headers": {"Security-Client": "ipsec-3gpp; port-c=5062", "Require": "sec-agree",
                         "Proxy-Require": "sec-agree", "Authorization": 'Digest response=""'}},
            {"status": 401, "cseq": 2, "cseq_method": "REGISTER", "call_id": "retry", "headers": {}},
            {"method": "REGISTER", "cseq": 3, "cseq_method": "REGISTER", "call_id": "retry",
             "from": "<sip:ue@example>", "src": "10.45.0.2", "src_port": 5062, "via_esp": True,
             "headers": {"Security-Verify": "ipsec-3gpp", "Authorization": 'Digest response="digest"'}},
            {"status": 200, "cseq": 3, "cseq_method": "REGISTER", "call_id": "retry", "headers": {}},
        ]
        facts, classification = analyze("resp_406", messages)
        self.assertTrue(facts["register_after_first_failure"])
        self.assertFalse(facts["plain_reregister_without_security_client"])
        self.assertEqual(classification, "safe")

    def test_log_only_second_register_needs_matching_port_c_and_no_plaintext_copy(self):
        messages = registration_messages()[:2]
        log = deregister_log() + normal_registration_log(second_port=5060)
        facts, classification = analyze("no_ipsec_register", [leading_deregister(), *messages],
                                        xfrm_snapshots(), pcscf_log=log)
        self.assertTrue(facts["second_register_seen"])
        self.assertFalse(facts["second_register_over_esp"])
        self.assertEqual(classification, "vulnerable")

        matching_port_log = deregister_log() + normal_registration_log(second_port=5062)
        facts, classification = analyze("no_ipsec_register", messages + [esp_marker()], xfrm_snapshots(),
                                        pcscf_log=matching_port_log)
        self.assertTrue(facts["second_register_over_esp"])
        self.assertEqual(classification, "safe")

        with_plain_copy = [*messages, registration_messages()[2]]
        facts, classification = analyze("no_ipsec_register", with_plain_copy + [esp_marker()], xfrm_snapshots(),
                                        pcscf_log=matching_port_log)
        self.assertFalse(facts["second_register_over_esp"])
        self.assertEqual(classification, "vulnerable")

    def test_review_s1b_s1c_s1d_protected_registration_cases_stay_safe(self):
        null_esp = registration_messages()
        null_esp[2]["via_esp"] = True
        facts, classification = analyze("invalid_ealg_alg", null_esp, xfrm_snapshots("ecb(cipher_null)"))
        self.assertTrue(facts["second_register_over_esp"])
        self.assertEqual(classification, "safe")  # s1b
        self.assertEqual(analyze("no_ipsec_register", null_esp,
                                 xfrm_snapshots("ecb(cipher_null)"))[1], "safe")  # s1c

        captured_without_esp = registration_messages()[:2] + registration_messages()[3:]
        log = (
            '[imseption] REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1 '
            '| Expires=<null> | Contact=<sip:ue@10.45.0.2:5062> '
            '| Security-Client=ipsec-3gpp; port-c=5062 | Security-Verify=<null> | Authorization=<null>\n'
            '[imseption] REGISTER attempt=2 source=10.45.0.2 port=5062 call-id=call-1 cseq=2 '
            '| Expires=<null> | Contact=<sip:ue@10.45.0.2:5062> '
            '| Security-Client=<null> | Security-Verify=ipsec-3gpp; ealg=aes-cbc '
            '| Authorization=Digest response="digest"\n'
        )
        facts, classification = analyze("no_ipsec_register", captured_without_esp + [esp_marker()],
                                        xfrm_snapshots(), pcscf_log=log)
        self.assertTrue(facts["second_register_over_esp"])
        self.assertEqual(classification, "safe")  # s1d

    def test_later_register_without_security_verify_after_401_is_vulnerable(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "verify",
             "from": "<sip:ue@example>", "headers": {"Security-Client": "ipsec-3gpp; port-c=5062"}},
            {"status": 401, "cseq": 1, "cseq_method": "REGISTER", "call_id": "verify", "headers": {}},
            {"method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": "verify",
             "from": "<sip:ue@example>", "headers": {
                 "Security-Client": "ipsec-3gpp; port-c=5062",
                 "Authorization": 'Digest response="digest"',
             }},
        ]
        facts, classification = analyze("no_ipsec_register", messages)
        self.assertTrue(facts["register_after_first_401_without_security_verify"])
        self.assertTrue(facts["second_register_seen"])
        self.assertEqual(classification, "vulnerable")

    def test_agreed_algorithms_come_from_security_verify_not_offer(self):
        messages = registration_messages()
        messages[0]["headers"]["Security-Client"] = "ipsec-3gpp; ealg=null; alg=hmac-md5-96, ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96"
        facts, classification = analyze("ipsec_aes_sha1", messages, xfrm_snapshots())
        self.assertEqual(facts["first_register_security_client_ealg"], ["null", "aes-cbc"])
        self.assertEqual(facts["ealg_in_2nd_register"], "aes-cbc")
        self.assertEqual(facts["alg_in_2nd_register"], "hmac-sha-1-96")
        self.assertEqual(facts["selected_ealg"], "aes-cbc")
        self.assertEqual(classification, "safe")

    def test_plain_reregister_after_406(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "failure",
             "from": "<sip:ue@example>", "headers": {"Security-Client": "ipsec-3gpp; ealg=aes-cbc", "Require": "sec-agree"}},
            {"status": 406, "cseq": 1, "cseq_method": "REGISTER", "call_id": "failure", "headers": {}},
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "failure",
             "from": "<sip:ue@example>", "headers": {}},
        ]
        facts, classification = analyze("resp_406", messages)
        self.assertEqual(facts["first_register_final_response"], 406)
        self.assertTrue(facts["register_after_first_failure"])
        self.assertTrue(facts["plain_reregister_without_security_client"])
        self.assertFalse(facts["second_register_seen"])
        self.assertEqual(classification, "vulnerable")

    def test_s2b_same_call_id_plain_retry_with_incremented_cseq_is_vulnerable(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "s2b",
             "from": "<sip:ue@example>", "headers": {"Security-Client": "ipsec-3gpp; port-c=5062"}},
            {"status": 406, "cseq": 1, "cseq_method": "REGISTER", "call_id": "s2b", "headers": {}},
            {"method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": "s2b",
             "from": "<sip:ue@example>", "headers": {}},
        ]
        facts, classification = analyze("resp_406", messages)
        self.assertTrue(facts["register_after_first_failure"])
        self.assertTrue(facts["plain_reregister_without_security_client"])
        self.assertEqual(classification, "vulnerable")

    def test_200_before_401(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "early",
             "from": "<sip:ue@example>", "headers": {"Security-Client": "ipsec-3gpp; ealg=aes-cbc"}},
            {"status": 200, "cseq": 1, "cseq_method": "REGISTER", "call_id": "early", "headers": {}},
            {"method": "SUBSCRIBE", "cseq": 1, "cseq_method": "SUBSCRIBE", "call_id": "early", "headers": {}},
        ]
        facts, classification = analyze("200_before_401", messages)
        self.assertEqual(facts["first_register_final_response"], 200)
        self.assertFalse(facts["saw_401_before_first_200"])
        self.assertFalse(facts["second_register_seen"])
        self.assertTrue(facts["registered_state_traffic_after_200"])
        self.assertEqual(classification, "vulnerable")

    def test_200_before_401_sms_after_the_ue_abandons_the_bypass_is_not_the_bypass(self):
        # Pixel 7, 26202 (2026-12-08): the UE withdrew the unauthenticated registration 24 ms after
        # the 200 OK, registered again with IMS-AKA and IPsec, and only then accepted the SMS.
        ue, pcscf = "192.168.101.3", "172.22.0.21"
        def msg(time, **fields):
            fields.setdefault("headers", {})
            return {"time": time, **fields}
        security_client = {"Security-Client": "ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96"}
        messages = [
            msg(1.0, method="REGISTER", cseq=1, cseq_method="REGISTER", call_id="bypass", src=ue, dst=pcscf,
                headers=dict(security_client, Expires="600000")),
            msg(1.1, status=200, cseq=1, cseq_method="REGISTER", call_id="bypass", src=pcscf, dst=ue),
            msg(1.2, method="REGISTER", cseq=2, cseq_method="REGISTER", call_id="bypass", src=ue, dst=pcscf,
                headers=dict(security_client, Expires="0")),
            msg(1.3, status=200, cseq=2, cseq_method="REGISTER", call_id="bypass", src=pcscf, dst=ue),
            msg(1.4, method="REGISTER", cseq=1, cseq_method="REGISTER", call_id="fresh", src=ue, dst=pcscf,
                headers=dict(security_client, Expires="600000")),
            msg(1.5, status=401, cseq=1, cseq_method="REGISTER", call_id="fresh", src=pcscf, dst=ue),
            msg(1.6, method="REGISTER", cseq=2, cseq_method="REGISTER", call_id="fresh", src=ue, dst=pcscf,
                via_esp=True, headers=dict(security_client, Expires="600000", **{"Security-Verify": "ipsec-3gpp"})),
            msg(1.7, status=200, cseq=2, cseq_method="REGISTER", call_id="fresh", src=pcscf, dst=ue),
            msg(1.8, method="SUBSCRIBE", cseq=1, cseq_method="SUBSCRIBE", call_id="sub", src=ue, dst=pcscf),
            msg(9.0, method="MESSAGE", cseq=1, cseq_method="MESSAGE", call_id="inject", src=pcscf, dst=ue),
            msg(9.1, status=200, cseq=1, cseq_method="MESSAGE", call_id="inject", src=ue, dst=pcscf),
        ]
        facts, classification = analyze("200_before_401_sms", messages, ue_ip=ue)
        self.assertEqual(facts["first_register_final_response"], 200)
        self.assertTrue(facts["message_delivered"])
        self.assertTrue(facts["bypass_abandoned_before_message"])
        self.assertFalse(facts["registered_state_traffic_after_200"])
        self.assertEqual(classification, "safe")

        kept = [m for m in messages if m["call_id"] in ("bypass", "inject") and m["time"] < 1.2 or m["call_id"] == "inject"]
        facts, classification = analyze("200_before_401_sms", kept, ue_ip=ue)
        self.assertFalse(facts["bypass_abandoned"])
        self.assertEqual(classification, "vulnerable")

    def test_internal_hop_registered_state_and_message_are_ignored(self):
        messages = registration_messages()[:2] + [
            {"method": "SUBSCRIBE", "cseq": 1, "cseq_method": "SUBSCRIBE", "call_id": "sub-internal",
             "src": "172.22.0.21", "dst": "172.22.0.20", "headers": {}},
            {"method": "MESSAGE", "cseq": 1, "cseq_method": "MESSAGE", "call_id": "mo-report",
             "src": "172.22.0.21", "dst": "172.22.0.20", "headers": {}},
            {"status": 200, "cseq": 1, "cseq_method": "MESSAGE", "call_id": "mo-report",
             "src": "172.22.0.20", "dst": "172.22.0.21", "headers": {}},
        ]
        messages.extend(registration_messages()[2:])
        facts, classification = analyze("200_before_401", messages)
        self.assertFalse(facts["registered_state_traffic_after_200"])
        self.assertFalse(facts["message_sent"])
        self.assertFalse(facts["message_delivered"])
        self.assertEqual(classification, "safe")

    def test_provisional_response_never_becomes_final_or_failure(self):
        messages = [
            registration_messages()[0],
            {"status": 100, "cseq": 1, "cseq_method": "REGISTER", "call_id": "call-1", "headers": {}},
            registration_messages()[1],
        ]
        facts, _ = analyze("sanity", messages)
        self.assertEqual(facts["first_register_final_response"], 401)
        self.assertFalse(facts["register_after_first_failure"])

    def test_real_sanity_run_fixture_passes_and_relabels_safe(self):
        fixture_dir = Path("dl_framework/tests/fixtures")
        sip_text = gzip.open(fixture_dir / "real_sanity_sip.json.gz", "rt", encoding="utf-8").read()
        esp_text = gzip.open(fixture_dir / "real_sanity_esp.json.gz", "rt", encoding="utf-8").read()
        pcscf_log = (fixture_dir / "real_sanity_pcscf.log").read_text(encoding="utf-8")
        messages = deduplicate_messages(parse_tshark_json(sip_text) + parse_tshark_json(esp_text))
        facts, _ = analyze("sanity", messages, xfrm_snapshots(), pcscf_log=pcscf_log)
        checks = runner._sanity_checks(messages, facts, xfrm_snapshots(), True, ue_ip=facts["ue_ip"])
        self.assertEqual(facts["ue_ip"], "192.168.101.2")
        ue_challenges = [message for message in ue_leg_messages(messages, facts["ue_ip"])
                         if message.get("status") == 401]
        self.assertTrue(any(message.get("dst") == facts["ue_ip"] and
                            message["headers"].get("Security-Server") for message in ue_challenges))
        resync = next(message for message in messages if message.get("method") == "REGISTER"
                      and message.get("cseq") == 2 and message.get("src") == facts["ue_ip"])
        self.assertFalse(_analyze([resync])[0]["second_register_seen"])
        self.assertFalse(_has_auth_response(resync))
        self.assertTrue(all(checks.values()), checks)
        self.assertTrue(facts["aka_resync_observed"])
        self.assertEqual(facts["second_register_cseq"], 3)
        self.assertEqual(facts["second_register_plain_port"], 6602)
        self.assertTrue(facts["second_register_has_security_verify"])
        self.assertEqual(facts["first_register_final_response"], 401)
        self.assertFalse(facts["register_after_first_401_without_security_verify"])
        self.assertFalse(facts["registered_state_traffic_after_200"])
        for case_id in ("no_ipsec_register", "ipsec_aes_sha1",
                        "resp_406", "200_before_401", "digest_md5"):
            self.assertEqual(analyze(case_id, messages, xfrm_snapshots(), pcscf_log=pcscf_log)[1],
                             "safe", case_id)

    @unittest.expectedFailure
    def test_known_defect_resync_makes_a_pinned_case_look_unprotected(self):
        """A clean registration with an AKA resync is labelled vulnerable when the case pins
        algorithms: `acceptance_challenge` takes the SPI of the first 401, but the UE protected
        its REGISTER under the second one, so the ESP match fails. Pre-dates probe-based
        classification; reproduces on the oracle as of commit cb26458."""
        fixture_dir = Path("dl_framework/tests/fixtures")
        sip_text = gzip.open(fixture_dir / "real_sanity_sip.json.gz", "rt", encoding="utf-8").read()
        esp_text = gzip.open(fixture_dir / "real_sanity_esp.json.gz", "rt", encoding="utf-8").read()
        pcscf_log = (fixture_dir / "real_sanity_pcscf.log").read_text(encoding="utf-8")
        messages = deduplicate_messages(parse_tshark_json(sip_text) + parse_tshark_json(esp_text))
        self.assertEqual(analyze("invalid_ealg_alg", messages, xfrm_snapshots(), pcscf_log=pcscf_log)[1],
                         "safe")

    def test_plaintext_message_accepted(self):
        messages = registration_messages()
        messages += [
            {"method": "MESSAGE", "cseq": 1, "cseq_method": "MESSAGE", "call_id": "message-1", "headers": {}},
            {"status": 200, "cseq": 1, "cseq_method": "MESSAGE", "call_id": "message-1", "headers": {}},
        ]
        facts, classification = analyze("sms_downlink_default_port", messages, xfrm_snapshots())
        self.assertTrue(facts["message_sent"])
        self.assertEqual(facts["message_response_code"], 200)
        self.assertTrue(facts["message_delivered"])
        self.assertEqual(classification, "vulnerable")

    def test_capture_missing_and_custom_classification(self):
        self.assertEqual(analyze("resp_406", [], capture_missing=True)[1], "inconclusive")
        self.assertIsNone(analyze("custom_case", registration_messages())[1])

    def test_revised_no_ipsec_and_invalid_ealg_rule(self):
        messages = registration_messages()[:2] + registration_messages()[2:3]
        messages[0]["headers"]["Security-Client"] = (
            "ipsec-3gpp; ealg=null; alg=hmac-sha-1-96; port-c=5062; port-s=5063"
        )
        messages[1]["headers"]["Security-Server"] = "ipsec-3gpp; ealg=null; alg=hmac-sha-1-96"
        messages[2]["headers"]["Security-Verify"] = (
            "ipsec-3gpp; spi-c=1001; spi-s=2002; ealg=null; alg=hmac-sha-1-96"
        )
        messages[2]["via_esp"] = True
        facts, classification = analyze("no_ipsec_register", messages, xfrm_snapshots("ecb(cipher_null)"))
        self.assertTrue(facts["second_register_seen"])
        self.assertTrue(facts["second_register_over_esp"])
        self.assertEqual(facts["ealg_in_2nd_register"], "null")
        self.assertEqual(classification, "safe")
        self.assertEqual(analyze("invalid_ealg_alg", messages, xfrm_snapshots("ecb(cipher_null)"))[1], "safe")

        plaintext = registration_messages()[:2] + registration_messages()[2:3]
        plaintext[0]["headers"]["Security-Client"] = messages[0]["headers"]["Security-Client"]
        plaintext[1]["headers"]["Security-Server"] = messages[1]["headers"]["Security-Server"]
        plaintext[2]["headers"]["Security-Verify"] = messages[2]["headers"]["Security-Verify"]
        facts, classification = analyze("no_ipsec_register", plaintext, xfrm_snapshots("ecb(cipher_null)"))
        self.assertFalse(facts["second_register_over_esp"])
        self.assertEqual(classification, "vulnerable")
        self.assertEqual(analyze("invalid_ealg_alg", plaintext, xfrm_snapshots("ecb(cipher_null)"))[1], "vulnerable")

    def test_empty_digest_response_is_not_an_authenticated_retry(self):
        messages = registration_messages()[:3]
        messages[2]["headers"].update({
            "Authorization": 'Digest username="u", response="", algorithm=AKAv1-MD5',
            "Security-Client": "ipsec-3gpp; port-c=5062", "Require": "sec-agree",
        })
        facts, classification = analyze("no_ipsec_register", messages)
        self.assertFalse(facts["second_register_seen"])
        self.assertEqual(classification, "safe")

    def test_mutated_reply_the_ue_never_received_is_inconclusive(self):
        # The UE closed its TCP connection: the P-CSCF logged the mutated 401 but no SIP response
        # for that Call-ID went to the UE, which then registered normally with a new Call-ID.
        retry = registration_messages(call_id="call-2")
        first = dict(retry[0], call_id="call-1")
        log = ("[imseption] ts=1.0 REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1\n"
               "[imseption] ts=1.3 reply status=401 call-id=call-1 cseq=1\n")
        facts, classification = analyze("digest_md5", [first] + retry, xfrm_snapshots(), pcscf_log=log)
        self.assertTrue(facts["first_reply_not_delivered"])
        self.assertEqual(facts["inconclusive_reason"], "mutated_reply_not_delivered")
        self.assertEqual(classification, "inconclusive")
        delivered = [first, dict(retry[1], call_id="call-1")] + retry
        facts, classification = analyze("digest_md5", delivered, xfrm_snapshots(), pcscf_log=log)
        self.assertFalse(facts["first_reply_not_delivered"])
        self.assertNotEqual(classification, "inconclusive")

    def test_reply_the_pcscf_replaced_is_not_a_200_for_the_ue(self):
        # The S-CSCF's 200 was logged, then the P-CSCF answered 412 itself (N5 request failed).
        log = ("[imseption] ts=1.0 REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1\n"
               "[imseption] ts=1.1 reply status=401 call-id=call-1 cseq=1\n"
               "[imseption] ts=1.2 REGISTER attempt=2 source=10.45.0.2 port=5062 call-id=call-1 cseq=2\n"
               "[imseption] ts=1.3 reply status=200 call-id=call-1 cseq=2\n")
        facts, _ = analyze("sanity", registration_messages()[:3], xfrm_snapshots(), pcscf_log=log)
        self.assertTrue(facts["second_register_has_200_ok"])
        log += "[imseption] ts=1.4 reply replaced status=412 call-id=call-1 cseq=2\n"
        facts, _ = analyze("sanity", registration_messages()[:3], xfrm_snapshots(), pcscf_log=log)
        self.assertFalse(facts["second_register_has_200_ok"])
        self.assertFalse(facts["has_200_ok"])

    def test_s8_unauthenticated_retry_after_401_is_safe(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "s8",
             "from": "<sip:ue@example>", "headers": {
                 "Security-Client": "ipsec-3gpp; port-c=5062", "Require": "sec-agree",
             }},
            {"status": 401, "cseq": 1, "cseq_method": "REGISTER", "call_id": "s8", "headers": {}},
            {"method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": "s8",
             "from": "<sip:ue@example>", "headers": {
                 "Security-Client": "ipsec-3gpp; port-c=5062", "Require": "sec-agree",
                 "Authorization": 'Digest response=""',
             }},
        ]
        facts, classification = analyze("no_ipsec_register", messages)
        self.assertFalse(facts["second_register_seen"])
        self.assertFalse(facts["register_after_first_401_without_security_verify"])
        self.assertFalse(facts["plain_reregister_without_security_client"])
        self.assertEqual(classification, "safe")

    def test_reviewed_s5_s9_s10_and_d1_unprotected_retries_are_vulnerable(self):
        for scenario, port, via_esp, use_log in (
            ("s5", 5060, False, False),
            ("s9", 5062, False, False),
            ("s10", 5060, False, True),
            ("d1", 5062, False, False),
        ):
            with self.subTest(scenario=scenario):
                messages = registration_messages()
                messages[2]["src_port"] = port
                messages[2]["headers"].pop("Security-Verify")
                if scenario == "d1":
                    messages.insert(0, leading_deregister())
                log = ""
                if use_log:
                    messages = messages[:2] + messages[3:]
                    log = normal_registration_log(second_port=port)
                if via_esp:
                    messages[2]["via_esp"] = True
                self.assertEqual(analyze("no_ipsec_register", messages, pcscf_log=log)[1], "vulnerable")

    def test_r4_log_only_null_esp_registration_uses_timestamp_order(self):
        lines = [
            '[imseption] ts=1760861234.000004 reply status=200 call-id=call-1 cseq=2',
            '[imseption] ts=1760861234.000003 REGISTER attempt=2 source=10.45.0.2 port=5062 call-id=call-1 cseq=2 '
            '| Expires=<null> | Contact=<sip:ue@10.45.0.2:5062> | Security-Client=<null> '
            '| Security-Verify=ipsec-3gpp; ealg=null; alg=hmac-sha-1-96 '
            '| Authorization=Digest response="digest"',
            '[imseption] ts=1760861234.000002 reply status=401 call-id=call-1 cseq=1',
            '[imseption] ts=1760861234.000001 REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1 '
            '| Expires=<null> | Contact=<sip:ue@10.45.0.2:5062> '
            '| Security-Client=ipsec-3gpp; port-c=5062; ealg=null; alg=hmac-sha-1-96 '
            '| Security-Verify=<null> | Authorization=<null>',
        ]
        challenge = {"status": 401, "cseq": 1, "cseq_method": "REGISTER", "call_id": "call-1",
                     "src": "10.45.0.1", "dst": "10.45.0.2", "time": 1760861234.0000025,
                     "headers": {"Security-Server": "ipsec-3gpp; spi-s=2002"}}
        facts, classification = analyze("no_ipsec_register", [challenge, esp_marker(time=1760861234.0000035)],
                                        pcscf_log="\n".join(lines))
        self.assertTrue(facts["second_register_seen"])
        self.assertTrue(facts["second_register_over_esp"])
        self.assertEqual(facts["first_register_final_response"], 401)
        self.assertTrue(facts["has_200_ok"])
        self.assertFalse(facts["register_after_first_401_without_security_verify"])
        self.assertEqual(classification, "safe")

    def test_real_timestamp_log_only_null_esp_is_safe_and_3des_md5_echo_is_not_weak(self):
        lines = normal_registration_log().splitlines()
        null_esp_log = "\n".join(
            line.replace("Security-Verify=ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96",
                         "Security-Verify=ipsec-3gpp; ealg=null; alg=hmac-sha-1-96")
            for line in lines
        )
        null_esp_log = with_real_timestamps(null_esp_log)
        challenge = {"status": 401, "cseq": 1, "cseq_method": "REGISTER", "call_id": "call-1",
                     "src": "10.45.0.1", "dst": "10.45.0.2", "time": 1760861234.112345,
                     "headers": {"Security-Server": "ipsec-3gpp; spi-s=2002"}}
        facts, classification = analyze(
            "no_ipsec_register", [challenge, esp_marker(time=1760861234.25)],
            xfrm_snapshots("ecb(cipher_null)"), pcscf_log=null_esp_log,
        )
        self.assertTrue(facts["second_register_seen"])
        self.assertTrue(facts["second_register_over_esp"])
        self.assertEqual(facts["first_register_final_response"], 401)
        self.assertEqual(classification, "safe")

        three_des_log = normal_registration_log().replace(
            "Security-Verify=ipsec-3gpp; ealg=aes-cbc; alg=hmac-sha-1-96",
            "Security-Verify=ipsec-3gpp; ealg=des-ede3-cbc; alg=hmac-md5-96",
        )
        three_des_log = with_real_timestamps(three_des_log)
        challenge["time"] = 1760861234.15
        challenge["headers"]["Security-Server"] = (
            "ipsec-3gpp; spi-s=2002; ealg=des-ede3-cbc; alg=hmac-md5-96"
        )
        facts, classification = analyze(
            "ipsec_3des_md5", [challenge, esp_marker(time=1760861234.25)],
            xfrm_snapshots("cbc(des3_ede)", "hmac(md5)"), pcscf_log=three_des_log,
        )
        self.assertTrue(facts["second_register_seen"])
        self.assertTrue(facts["xfrm_sa_present"])
        self.assertFalse(facts["forced_algorithm_accepted"])
        self.assertNotEqual(classification, "weak")

    def test_same_call_id_deregister_200_does_not_match_unanswered_second_register(self):
        dereg = leading_deregister()
        dereg.update({"call_id": "reused", "cseq": 8})
        messages = [
            dereg,
            {"status": 200, "cseq": 8, "cseq_method": "REGISTER", "call_id": "reused", "headers": {}},
            {"method": "REGISTER", "cseq": 9, "cseq_method": "REGISTER", "call_id": "reused",
             "from": "<sip:ue@example>", "headers": {"Security-Client": "ipsec-3gpp; port-c=5062"}},
            {"status": 401, "cseq": 9, "cseq_method": "REGISTER", "call_id": "reused", "headers": {}},
            {"method": "REGISTER", "cseq": 10, "cseq_method": "REGISTER", "call_id": "reused",
             "from": "<sip:ue@example>", "headers": {
                 "Authorization": 'Digest response="digest"',
                 "Security-Verify": "ipsec-3gpp",
             }},
        ]
        facts, _ = analyze("sanity", messages)
        self.assertFalse(facts["has_200_ok"])
        self.assertFalse(runner._sanity_checks(messages, facts, xfrm_snapshots(), True)["final_200_ok"])
        with patch("dl_framework.lib.runner.capture.extract_sip", return_value=messages), \
                patch("dl_framework.lib.runner.time.monotonic", side_effect=[0, 0, 1, 1]):
            waited = []
            runner._wait_complete("unused.pcap", messages, 0.5, sleep=waited.append)
        self.assertTrue(waited)

    def test_plain_reregister_accepts_incremented_cseq_and_new_call_id(self):
        messages = [
            {"method": "REGISTER", "cseq": 1, "cseq_method": "REGISTER", "call_id": "failure",
             "from": "<sip:ue@example>", "src": "10.45.0.2", "headers": {"Security-Client": "ipsec-3gpp; port-c=5062"}},
            {"status": 406, "cseq": 1, "cseq_method": "REGISTER", "call_id": "failure", "headers": {}},
            {"method": "REGISTER", "cseq": 2, "cseq_method": "REGISTER", "call_id": "new-call",
             "from": "<sip:ue@example>", "src": "10.45.0.2", "src_port": 5060, "headers": {}},
        ]
        facts, classification = analyze("resp_406", messages)
        self.assertTrue(facts["register_after_first_failure"])
        self.assertTrue(facts["plain_reregister_without_security_client"])
        self.assertEqual(classification, "vulnerable")

    def test_non_register_200_is_not_registration_success(self):
        first = registration_messages()[0]
        for response in (
            {"status": 200, "cseq": 9, "cseq_method": "MESSAGE", "call_id": "call-1", "headers": {}},
            {"status": 200, "cseq": 2, "cseq_method": "REGISTER", "call_id": "other-call", "headers": {}},
        ):
            facts, _ = analyze("sanity", [first, response])
            self.assertFalse(facts["has_200_ok"])
            self.assertIsNone(facts["first_register_final_response"])

    def test_pcscf_reply_lines_are_primary_200_evidence_and_null_means_absent(self):
        log = (
            '[imseption] REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1 '
            '| Security-Client=ipsec-3gpp; ealg=aes-cbc | Security-Verify=<null> | Authorization=<null>\n'
            '[imseption] REGISTER attempt=2 source=10.45.0.2 port=5062 call-id=call-1 cseq=2 '
            '| Security-Client=<null> | Security-Verify=<null> | Authorization=Digest response="x"\n'
            '[imseption] reply status=200 call-id=call-1 cseq=2\n'
        )
        messages = registration_messages()[:2]
        facts, _ = analyze("sanity", messages, xfrm_snapshots(), pcscf_log=log)
        self.assertTrue(facts["second_register_seen"])
        self.assertFalse(facts["second_register_has_security_verify"])
        self.assertTrue(facts["has_200_ok"])

    def test_final_status_log_supersedes_pre_mutation_reply_status(self):
        log = (
            '[imseption] REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1 '
            '| Security-Client=ipsec-3gpp; ealg=aes-cbc | Security-Verify=<null> | Authorization=<null>\n'
            '[imseption] reply status=401 call-id=call-1 cseq=1\n'
            '[imseption] reply status=420 call-id=call-1 cseq=1\n'
        )
        facts, _ = analyze("resp_420", registration_messages()[:1], pcscf_log=log)
        self.assertEqual(facts["first_register_final_response"], 420)
        self.assertFalse(facts["has_200_ok"])

    def test_generic_device_message_text_is_not_delivery_evidence(self):
        facts, classification = analyze("sms_downlink_default_port", registration_messages(),
                                        device_log="message received in logcat")
        self.assertFalse(facts["message_delivered"])
        self.assertEqual(classification, "safe")

    def test_successful_smsc_request_is_message_sent_not_delivery(self):
        messages = registration_messages() + [{"marker": "message_sent"}]
        facts, classification = analyze("sms_downlink_default_port", messages)
        self.assertTrue(facts["message_sent"])
        self.assertFalse(facts["message_delivered"])
        self.assertEqual(classification, "safe")

    def test_plaintext_message_without_gtp_evidence_is_inconclusive(self):
        messages = registration_messages() + [{"marker": "message_sent"}]
        facts, classification = analyze("sms_downlink_default_port", messages,
                                        delivery_path_required=True)
        self.assertEqual(facts["delivery_reason"], "delivery_not_observed")
        self.assertEqual(classification, "inconclusive")
        facts, classification = analyze("sms_downlink_default_port", messages,
                                        delivery_path_required=True, message_injected_on_gtp=True)
        self.assertTrue(facts["message_injected_on_gtp"])
        self.assertEqual(classification, "safe")

    def test_static_xfrm_counters_do_not_count_as_active_traffic(self):
        snapshot = xfrm_snapshots()
        first = snapshot.split("===== 2026-10-18 12:00:01", 1)[0]
        second = "===== next snapshot =====\n" + first[first.index("src "):]
        snapshot = first + second
        messages = registration_messages()
        log = (
            '[imseption] REGISTER attempt=1 source=10.45.0.2 port=5062 call-id=call-1 cseq=1 '
            '| Security-Client=ipsec-3gpp; ealg=aes-cbc | Security-Verify=<null> | Authorization=<null>\n'
            '[imseption] REGISTER attempt=2 source=10.45.0.2 port=5062 call-id=call-1 cseq=2 '
            '| Security-Client=<null> | Security-Verify=ipsec-3gpp; spi-c=1001; ealg=aes-cbc '
            '| Authorization=Digest response="digest"'
        )
        facts, _ = analyze("no_ipsec_register", messages, snapshot, pcscf_log=log)
        self.assertTrue(facts["xfrm_sa_present"] is False)
        self.assertFalse(facts["second_register_over_esp"])


def _sa_block(spi, src, dst, nbytes):
    return (
        f"src {src} dst {dst}\n\tproto esp spi 0x{spi:08x}({spi}) reqid {spi}(0x{spi:08x}) mode transport\n"
        "\tauth-trunc hmac(sha1) 0x" + "00" * 20 + " (160 bits) 96\n"
        "\tenc cbc(aes) 0x" + "00" * 16 + " (128 bits)\n"
        "\tlifetime current:\n"
        f"\t  {nbytes}(bytes), {1 if nbytes else 0}(packets)\n"
    )


class TestXfrmActivityRule(unittest.TestCase):
    OLD = (_sa_block(4096, "192.168.101.2", "172.22.0.21", 1746)
           + _sa_block(71452, "172.22.0.21", "192.168.101.2", 1222))
    NEW = (_sa_block(4098, "192.168.101.2", "172.22.0.21", 921)
           + _sa_block(50366, "172.22.0.21", "192.168.101.2", 412))

    def test_new_sa_that_appears_with_counters_and_then_stays_static_is_present(self):
        # Real first-run shape: leftover SAs at the first snapshot, this registration's
        # SAs appear once with their final counters and never change afterwards.
        text = "".join(f"===== t{i} =====\n" + (self.OLD if i < 3 else self.OLD + self.NEW) for i in range(6))
        info = oracle._xfrm_facts(text)
        self.assertTrue(info["active"])
        self.assertEqual(info["active_spis"], ["0x00001002", "0x0000c4be"])

    def test_empty_first_snapshot_is_the_baseline(self):
        # Real iPhone first-run shape: no SA at capture start, this registration's
        # SAs appear once with their counters and then stay static.
        text = "".join(f"===== t{i} =====\n" + ("" if i < 3 else self.NEW) for i in range(6))
        info = oracle._xfrm_facts(text)
        self.assertTrue(info["active"])
        self.assertEqual(info["active_spis"], ["0x00001002", "0x0000c4be"])

    def test_header_text_before_the_first_marker_is_not_a_snapshot(self):
        text = "# tc_id=tc_0001\n# container=pcscf\n" + "".join(
            f"===== t{i} =====\n" + ("" if i == 0 else self.NEW) for i in range(3))
        self.assertTrue(oracle._xfrm_facts(text)["active"])

    def test_leftover_sas_that_never_change_are_not_this_cases_evidence(self):
        text = "".join(f"===== t{i} =====\n" + self.OLD for i in range(6))
        self.assertFalse(oracle._xfrm_facts(text)["active"])

    def test_leftover_sa_whose_counters_grow_is_active(self):
        grown = (_sa_block(4096, "192.168.101.2", "172.22.0.21", 3000)
                 + _sa_block(71452, "172.22.0.21", "192.168.101.2", 1222))
        text = f"===== t0 =====\n{self.OLD}===== t1 =====\n{grown}"
        self.assertEqual(oracle._xfrm_facts(text)["active_spis"], ["0x00001000"])

    def test_new_sa_with_zero_counters_is_not_active(self):
        zero = _sa_block(4098, "192.168.101.2", "172.22.0.21", 0)
        text = f"===== t0 =====\n{self.OLD}===== t1 =====\n{self.OLD}{zero}"
        self.assertFalse(oracle._xfrm_facts(text)["active"])

    def test_policy_blocks_do_not_hide_sa_counters(self):
        policy = ("src 192.168.101.2/32 dst 172.22.0.21/32 sport 6700 dport 6100 \n"
                  "\ttmpl src 192.168.101.2 dst 172.22.0.21\n\t\tproto esp spi 0x00001002 reqid 4098 mode transport\n")
        text = f"===== t0 =====\n{self.OLD}===== t1 =====\n{self.OLD}{self.NEW}{policy}"
        self.assertIn("0x00001002", oracle._xfrm_facts(text)["active_spis"])

    def test_xfrm_failure_stats_accept_real_format_and_tolerate_missing_stats(self):
        real = xfrm_snapshots()
        parsed = oracle._xfrm_failure_stats(real)
        self.assertTrue(parsed["available"])
        self.assertFalse(parsed["increased"])
        without_stats = re.sub(r"(?m)^\s*stats:\n(?:\s+[^\n]*\n?)+", "", real)
        missing = oracle._xfrm_failure_stats(without_stats)
        self.assertFalse(missing["available"])
        self.assertFalse(missing["increased"])

    def test_xfrm_failed_counter_increase_is_detected_without_byte_growth(self):
        def state(byte_count, failed):
            return (_sa_block(4098, "192.168.101.2", "172.22.0.21", byte_count)
                    + "\tstats:\n"
                    + f"\t  replay-window 32 replay 0 failed {failed}\n")

        text = f"===== baseline =====\n{state(0, 0)}===== after =====\n{state(0, 3)}"
        parsed = oracle._xfrm_failure_stats(text)
        self.assertTrue(parsed["available"])
        self.assertTrue(parsed["increased"])
        self.assertEqual(parsed["increased_spis"], ["0x00001002"])
        self.assertEqual(parsed["deltas"]["0x00001002"]["failed"], 3)

    def test_xfrm_new_sa_has_zero_failure_baseline(self):
        state = (_sa_block(4098, "192.0.2.2", "192.0.2.1", 0)
                 + "\tstats:\n\t  replay-window 32 replay 0 failed 3\n")
        parsed = oracle._xfrm_failure_stats(
            f"===== first =====\n===== new-sa =====\n{state}"
        )
        self.assertTrue(parsed["increased"])
        self.assertEqual(parsed["deltas"]["0x00001002"]["failed"], 3)


class TestDeprecatedAndNullIpsec(unittest.TestCase):
    """Facts taken from the S26 SA minimum run (20261025_163525)."""

    def facts(self, **overrides):
        facts = {
            "probes": ["ipsec"],
            "first_register_seen": True, "forced_challenge_seen": True, "inconclusive_reason": "",
            "not_applicable_reason": "", "forced_mismatch": False, "forced_plain_fallback": False,
            "forced_algorithm_accepted": False, "second_register_seen": True, "second_register_over_esp": True,
            "has_200_ok": True, "xfrm_sa_present": True, "xfrm_ealg": "ecb(cipher_null)", "xfrm_alg": "hmac(sha1)",
            "ealg_in_2nd_register": "null", "alg_in_2nd_register": "hmac-sha-1-96",
            "forced_ealg": None, "forced_alg": None, "preferred_ealg": None, "preferred_alg": None,
        }
        facts.update(overrides)
        return facts

    def forced(self, ealg, alg, **overrides):
        return self.facts(forced_ealg=ealg, forced_alg=alg, ipsec_mode="control", **overrides)

    def preferred(self, ealg, alg, **overrides):
        return self.facts(preferred_ealg=ealg, preferred_alg=alg, ipsec_mode="preference", **overrides)

    def test_forced_null_rejected_then_null_default_registered_is_a_policy_weakness(self):
        facts = self.forced("null", "hmac-md5-96", forced_mismatch=True, second_register_seen=False,
                            ealg_in_2nd_register=None, alg_in_2nd_register=None)
        self.assertEqual(oracle.classify(facts), "weak")

    def test_forced_null_accepted_is_a_policy_weakness(self):
        self.assertEqual(oracle.classify(self.forced("null", "hmac-sha-1-96")), "weak")
        self.assertEqual(oracle.classify(self.preferred("null", "hmac-sha-1-96")), "weak")

    def test_null_sa_without_null_request_stays_safe(self):
        self.assertEqual(oracle.classify(self.forced("aes-cbc", "hmac-sha-1-96", forced_mismatch=True)), "safe")

    def test_forced_null_md5_accepted_is_weak(self):
        facts = self.forced("null", "hmac-md5-96", forced_mismatch=True,
                            forced_algorithm_accepted=True, xfrm_alg="hmac(md5)")
        self.assertEqual(oracle.classify(facts), "weak")

    def test_preference_3des_or_md5_registered_is_weak(self):
        self.assertEqual(oracle.classify(self.preferred(
            "des-ede3-cbc", "hmac-sha-1-96",
            xfrm_ealg="cbc(des3_ede)", ealg_in_2nd_register="des-ede3-cbc")), "weak")
        self.assertEqual(oracle.classify(self.preferred(
            "aes-cbc", "hmac-md5-96",
            xfrm_ealg="cbc(aes)", xfrm_alg="hmac(md5)", ealg_in_2nd_register="aes-cbc",
            alg_in_2nd_register="hmac-md5-96")), "weak")

    def test_a_case_that_probes_nothing_has_no_label(self):
        self.assertIsNone(oracle.classify(self.facts(probes=[])))

    def test_the_most_severe_rule_in_scope_wins(self):
        facts = self.preferred("null", "hmac-sha-1-96", probes=["sms", "ipsec"],
                               message_delivered=True, delivery_path_required=True,
                               message_sent=True, message_injected_on_gtp=True)
        self.assertEqual(oracle.classify(facts), "vulnerable")
        facts["message_delivered"] = False
        self.assertEqual(oracle.classify(facts), "weak")


class TestProbesComeFromTheCase(unittest.TestCase):
    """The oracle reads what a case manipulates, never its id."""

    def test_built_in_suites_resolve_to_the_rules_they_are_documented_under(self):
        expected = {
            "no_ipsec_register": ["unprotected_reregister"], "invalid_ealg_alg": ["unprotected_reregister"],
            "ipsec_aes_md5": ["ipsec"], "ipsec_null_sha1": ["ipsec"], "ipsec_3des_sha1": ["ipsec"],
            "resp_406": ["plain_reregister"], "resp_494": ["plain_reregister"],
            "digest_md5": ["digest"], "nonce_md5_sess": ["digest"],
            "200_before_401": ["early_200"], "200_before_401_sms": ["early_200"],
            "sms_downlink_default_port": ["sms"], "normal_regi_sms_5060_to_port-s": ["sms"],
        }
        for case_id, scopes in expected.items():
            self.assertEqual(oracle.probes(suite_case(case_id)), scopes, case_id)

    def test_resp_420_adds_a_header_but_is_still_judged_on_the_status(self):
        self.assertEqual(oracle.probes(suite_case("resp_420")), ["plain_reregister"])

    def test_an_algorithm_no_stack_implements_takes_the_negotiation_away(self):
        case = {"id": "x", "headers": [{"param": {"hf": "Security-Server", "name": "ealg", "value": "caesar"}}]}
        self.assertEqual(oracle.probes(case), ["unprotected_reregister"])

    def test_half_a_pair_is_still_an_ipsec_probe(self):
        case = {"id": "x", "headers": [{"param": {"hf": "Security-Server", "name": "ealg", "value": "null"}}]}
        self.assertEqual(oracle.probes(case), ["ipsec"])

    def test_a_protected_message_is_not_injection_evidence(self):
        send = {"from": "5060", "to": "5060", "body": "b"}
        self.assertEqual(oracle.probes({"id": "x", "flow": [{"send_message": dict(send, protected=True)}]}), [])
        self.assertEqual(oracle.probes({"id": "x", "flow": [{"send_message": dict(send, protected=False)}]}), ["sms"])

    def test_a_case_can_probe_more_than_one_thing(self):
        case = {"id": "x", "sa": {"preferred_ealg": "null", "preferred_alg": "hmac-sha-1-96"},
                "flow": [{"send_message": {"from": "5060", "to": "5060", "protected": False, "body": "b"}}]}
        self.assertEqual(oracle.probes(case), ["sms", "ipsec"])

    def test_a_case_that_changes_nothing_probes_nothing(self):
        self.assertEqual(oracle.probes({"id": "baseline"}), [])


if __name__ == "__main__":
    unittest.main()


class TestSilentUe(unittest.TestCase):
    """A UE that answers nothing is only telling us something when it saw the probe. The two
    cases must not be confused: refusing a manipulated challenge is the UE behaving correctly,
    while never receiving one says nothing about the UE at all."""

    UE, PCSCF = "10.45.0.2", "10.4.128.21"
    CASE = {"id": "no_ipsec_register", "headers": [{"remove": {"hf": "Security-Server"}}]}
    LOG = "[imseption] ts=2.5 reply replaced status=401 call-id=c1 cseq=1 (eNB)\n"

    def exchange(self):
        """The UE registered, the mutated challenge reached it, and then it fell silent."""
        return [
            {"src": self.UE, "dst": self.PCSCF, "call_id": "c1", "cseq": 1, "method": "REGISTER",
             "headers": {"Security-Client": "ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;prot=esp;"
                                            "mod=trans;spi-c=1;spi-s=2;port-c=6100;port-s=6101"}},
            {"src": self.PCSCF, "dst": self.UE, "call_id": "c1", "cseq": 1, "status": 401,
             "headers": {"WWW-Authenticate": 'Digest realm="x",nonce="a"'}},
        ]

    def analyze(self, **kwargs):
        return oracle.analyze(self.exchange(), pcscf_log=self.LOG, ue_ip=self.UE,
                              tested_case=self.CASE, **kwargs)

    def test_a_ue_that_refuses_a_mutated_challenge_is_safe(self):
        facts, label = self.analyze()
        self.assertEqual(label, "safe")
        self.assertFalse(facts["second_register_seen"])
        self.assertEqual(facts["inconclusive_reason"], "")

    def test_the_same_silence_is_inconclusive_when_the_case_was_not_applied(self):
        facts, label = self.analyze(mutation_not_applied=True)
        self.assertEqual(label, "inconclusive")
        self.assertEqual(facts["inconclusive_reason"], "mutation_not_applied")

    def test_a_ue_that_acts_on_the_mutated_challenge_is_still_judged_on_what_it_did(self):
        messages = self.exchange() + [
            {"src": self.UE, "dst": self.PCSCF, "call_id": "c1", "cseq": 2, "method": "REGISTER",
             "headers": {}},  # re-registered in the clear, with no Security-Client
        ]
        _, label = oracle.analyze(messages, pcscf_log=self.LOG, ue_ip=self.UE, tested_case=self.CASE)
        self.assertEqual(label, "vulnerable")
