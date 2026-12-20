import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dl_framework.lib.cases import load_cases
from dl_framework.lib.mutator import (
    BASELINE, apply_ops_text, fingerprint, install, listen_also, listen_ports, modparams, render, render_group,
    resolve_case, restore,
)


with Path("dl_framework/tests/fixtures/sample_401.txt").open("r", encoding="utf-8", newline="") as fixture:
    SAMPLE_401 = fixture.read()


def _headers(message):
    return [line for line in message.split("\r\n") if ":" in line]


class TestMutator(unittest.TestCase):
    def test_every_builtin_render_agrees_with_wire_oracle(self):
        count = 0
        golden_ids = set()
        for path in ("dl_framework/suites/minimum.yaml", "dl_framework/suites/sms.yaml"):
            cases, errors = load_cases(path)
            self.assertEqual(errors, [], path)
            for raw_case in cases:
                with patch("dl_framework.lib.mutator.secrets.token_bytes", return_value=bytes(range(32))):
                    case = resolve_case(raw_case)
                snippet = render(case)
                if case.get("headers"):
                    golden_path = Path("dl_framework/tests/golden") / f"{case['id']}.401.txt"
                    with golden_path.open("r", encoding="utf-8", newline="") as expected_file:
                        expected = expected_file.read()
                    self.assertEqual(apply_ops_text(SAMPLE_401, case), expected, case["id"])
                    golden_ids.add(case["id"])
                self.assertIn("route[IMSEPTION_MUTATE] {", snippet, case["id"])
                self.assertIn("route[IMSEPTION_MUTATE_200] {", snippet, case["id"])
                self.assertIn("route[IMSEPTION_REQ] {", snippet, case["id"])
                self.assertNotRegex(snippet, r"route\[[^]]+\]\s*\{\s*\}")
                self.assertEqual(set(modparams(case)), {"ipsec_preferred_ealg", "ipsec_preferred_alg"})
                for item in case.get("headers", []):
                    op, arg = next(iter(item.items()))
                    if op == "remove":
                        self.assertIn(f'remove_hf("{arg["hf"]}")', snippet)
                    elif op == "set":
                        self.assertIn(f'$var(imseption_hdr_', snippet)
                        self.assertIn(f'{arg["hf"]}: $var(', snippet)
                    elif op == "add":
                        if arg["hf"].lower() in {"www-authenticate", "security-server"}:
                            self.assertIn(f'{arg["hf"]}: $var(', snippet)
                        else:
                            self.assertIn(f'{arg["hf"]}: {_display_value(arg["value"])}', snippet)
                    elif op == "param":
                        self.assertIn(f"{arg['name']}=", snippet)
                        self.assertIn("{re.subst,/", snippet)
                        self.assertTrue("/gi});" in snippet or "/g});" in snippet)
                    elif op == "subst":
                        self.assertIn("re.subst", snippet)
                    elif op == "status":
                        status_target = "200" if case.get("target") == "200" else "401"
                        self.assertIn(
                            f'change_reply_status({arg["code"]}, "{arg["reason"]}")',
                            snippet,
                        )
                        self.assertIn(
                            f'#!define IMSEPTION_STATUS_{status_target} if ', snippet
                        )
                        self.assertIn('[imseption] ts=$TV(Sn) status=', snippet)
                        self.assertIn(
                            f'[imseption] ts=$TV(Sn) reply status={arg["code"]} call-id=$ci cseq=$cs',
                            snippet,
                        )
                if any(next(iter(item)) != "status" for item in case.get("headers", [])):
                    self.assertLess(snippet.index("msg_apply_changes();"),
                                    min(pos for pos in (snippet.find("remove_hf("), snippet.find("append_hf("))
                                        if pos >= 0))
                self.assertNotIn("assign_hf_value(", snippet)
                self.assertNotIn("remove_hf_idx(", snippet)
                self.assertNotIn("while (", snippet)
                self.assertNotIn("drop_reply", snippet)
                count += 1
        self.assertEqual(count, 27)
        self.assertEqual(golden_ids, {path.stem.removesuffix(".401") for path in Path("dl_framework/tests/golden").glob("*.401.txt")})

    def test_forced_ipsec_cases_only_change_security_server_text(self):
        cases, errors = load_cases("dl_framework/suites/minimum.yaml")
        self.assertEqual(errors, [])
        baseline = {"ipsec_preferred_ealg": "null", "ipsec_preferred_alg": None}
        forced = [case for case in cases if case["id"].startswith("ipsec_")]
        self.assertEqual(len(forced), 6)
        for case in forced:
            with self.subTest(case=case["id"]):
                rendered = render(case)
                self.assertEqual(modparams(case, baseline), baseline)
                self.assertEqual([item["param"]["hf"] for item in case["headers"]],
                                 ["Security-Server", "Security-Server"])
                self.assertIn("ealg=", rendered)
                self.assertIn("alg=", rendered)

    def test_group_render_dispatches_minimum_and_sms_cases(self):
        for suite in ("minimum.yaml", "sms.yaml"):
            cases, errors = load_cases(f"dl_framework/suites/{suite}")
            self.assertEqual(errors, [])
            group = [resolve_case(case) for case in cases if not case.get("sa")]
            snippet = render_group(group)
            for index in range(1, len(group) + 1):
                for route in ("IMSEPTION_MUTATE", "IMSEPTION_MUTATE_200", "IMSEPTION_REQ"):
                    self.assertIn(f"route[{route}_c{index}]", snippet)
                    self.assertIn(f"route({route}_c{index})", snippet)
            self.assertIn("$sht(imseption_case=>active)", snippet)
            self.assertIn("dispatch baseline", snippet)
            for route in ("IMSEPTION_MUTATE", "IMSEPTION_MUTATE_200", "IMSEPTION_REQ"):
                match = re.search(rf"route\[{route}\]\s*\{{(.*?)\n\}}", snippet, re.DOTALL)
                self.assertIsNotNone(match)
                body = match.group(1)
                self.assertRegex(body, r"(?s)^\s*if \(.*?\) route\(.*?\);(?:\s*else if \(.*?\) route\(.*?\);)*\s*else \{ xlog\(.*dispatch baseline.*\); \}\s*$")

    def test_group_render_defines_each_route_once(self):
        for suite in ("minimum.yaml", "sms.yaml"):
            cases, errors = load_cases(f"dl_framework/suites/{suite}")
            self.assertEqual(errors, [])
            group = [resolve_case(case) for case in cases if not case.get("sa")]
            snippet = render_group(group)
            for name in ("IMSEPTION_MUTATE", "IMSEPTION_MUTATE_200", "IMSEPTION_REQ"):
                self.assertEqual(len(re.findall(rf"^route\[{name}\]\s*\{{", snippet, re.MULTILINE)), 1)
            for index in range(1, len(group) + 1):
                for name in ("IMSEPTION_MUTATE", "IMSEPTION_MUTATE_200", "IMSEPTION_REQ"):
                    self.assertEqual(
                        len(re.findall(rf"^route\[{name}_c{index}\]\s*\{{", snippet, re.MULTILINE)), 1
                    )

    def test_tracked_baseline_has_only_nonempty_logging_routes(self):
        tracked = Path("pcscf/route/imseption_mutate.cfg").read_text(encoding="utf-8")
        self.assertEqual(tracked, BASELINE)
        self.assertTrue(all("ts=$TV(Sn)" in line for line in tracked.splitlines()
                            if "[imseption]" in line))
        for name in ("IMSEPTION_MUTATE", "IMSEPTION_MUTATE_200", "IMSEPTION_REQ"):
            match = re.search(rf"route\[{name}\]\s*\{{(.*?)\n\}}", tracked, re.DOTALL)
            self.assertIsNotNone(match)
            statements = [line.strip() for line in match.group(1).splitlines() if line.strip()]
            self.assertEqual(len(statements), 1, name)
            self.assertRegex(statements[0], r"^xlog\s*\(")
        register = Path("pcscf/route/register.cfg").read_text(encoding="utf-8")
        request_hook = register.split("route[REGISTER] {", 1)[1].split("\n}", 1)[0]
        init = request_hook.index("if ($sht(imseption_attempts=>$si) == $null)")
        increment = request_hook.index("$sht(imseption_attempts=>$si) = $sht(imseption_attempts=>$si) + 1;")
        request_identity = request_hook.index('$var(imseption_request_id) = $ci + "/" + $cs;')
        last_identity = request_hook.index("$sht(imseption_last_register=>$si) = $var(imseption_request_id);")
        log_route = request_hook.index("route(IMSEPTION_REQ);")
        self.assertIn('!($hdr(Expires) =~ "^[[:blank:]]*0[[:blank:]]*$")', request_hook)
        self.assertIn('expires[[:blank:]]*=[[:blank:]]*0', request_hook)
        self.assertLess(request_identity, init)
        self.assertLess(init, increment)
        self.assertLess(increment, last_identity)
        self.assertLess(increment, log_route)
        self.assertNotRegex(tracked, r"\b(?:append_hf|remove_hf|change_reply_status|send_reply)\s*\(")
        config = Path("pcscf/kamailio_pcscf.cfg").read_text(encoding="utf-8")
        self.assertIn('include_file "route/imseption_mutate.cfg"', config)
        self.assertIn('modparam("htable", "htable", "imseption_last_register=>size=8;autoexpire=1800;")', config)
        self.assertNotIn('modparam("ims_ipsec_pcscf", "ipsec_preferred_alg"', config)

    def test_resolved_nonce_fingerprint_and_render_are_stable(self):
        cases, errors = load_cases("dl_framework/suites/minimum.yaml")
        self.assertEqual(errors, [])
        raw = next(case for case in cases if case["id"] == "nonce_md5")
        resolved = resolve_case(raw)
        self.assertRegex(resolved["headers"][1]["param"]["value"], r"^[A-Za-z0-9+/]{43}=$")
        self.assertEqual(fingerprint(resolved), fingerprint(resolved))
        rendered = render(resolved)
        escaped_nonce = resolved["headers"][1]["param"]["value"].replace("/", r"\/")
        self.assertIn(f'nonce="{escaped_nonce}"', rendered)
        nonce_subst = next(line for line in rendered.splitlines() if "nonce=" in line and "re.subst" in line)
        self.assertNotIn(r'nonce=\"', nonce_subst)
        self.assertEqual(rendered, render(resolved))

    def test_random_nonce_slashes_are_escaped_once_for_kamailio(self):
        case = {"id": "nonce", "headers": [
            {"param": {"hf": "WWW-Authenticate", "name": "nonce", "value": "random"}},
        ]}
        with patch("dl_framework.lib.mutator.secrets.token_bytes", return_value=b"\xff" * 32):
            resolved = resolve_case(case)
        rendered = render(resolved)
        nonce_subst = next(line for line in rendered.splitlines() if "nonce=" in line and "re.subst" in line)
        self.assertIn(r"\/", nonce_subst)
        self.assertNotIn(r"\\/", nonce_subst)
        escaped_nonce = resolved["headers"][0]["param"]["value"].replace("/", r"\/")
        self.assertIn(f'nonce="{escaped_nonce}"', nonce_subst)

    def test_header_operations_chain_preserve_crlf_and_strip_ck_ik(self):
        case = {"headers": [
            {"param": {"hf": "WWW-Authenticate", "name": "algorithm", "value": "MD5"}},
            {"param": {"hf": "WWW-Authenticate", "name": "nonce", "value": "new"}},
            {"subst": {"hf": "WWW-Authenticate", "re": "realm=", "to": "realm=changed-"}},
            {"param": {"hf": "Security-Server", "name": "ealg", "value": "aes-cbc"}},
            {"param": {"hf": "Security-Server", "name": "alg", "value": "hmac-sha-1-96"}},
        ]}
        output = apply_ops_text(SAMPLE_401, case)
        self.assertIn('realm=changed-"ims.mnc008.mcc450.3gppnetwork.org"', output)
        self.assertIn("algorithm=MD5", output)
        self.assertIn("nonce=new", output)
        self.assertIn("ealg=aes-cbc", output)
        self.assertIn("alg=hmac-sha-1-96", output)
        self.assertNotRegex(output, r"(?i)\b(?:ck|ik)\s*=")
        self.assertEqual(output.count("WWW-Authenticate:"), 1)
        self.assertEqual(output.count("Security-Server:"), 1)
        self.assertNotIn("\n", output.replace("\r\n", ""))

    def test_digest_parameters_use_commas_and_match_the_first_parameter(self):
        first = ('SIP/2.0 401 Unauthorized\r\n'
                 'WWW-Authenticate: Digest algorithm=AKAv1-MD5, realm="ims", nonce="n"\r\n\r\n')
        changed = apply_ops_text(first, {"headers": [
            {"param": {"hf": "WWW-Authenticate", "name": "algorithm", "value": "MD5"}},
        ]})
        self.assertIn('Digest algorithm=MD5, realm="ims", nonce="n"', changed)
        self.assertEqual(changed.count("algorithm="), 1)

        missing = ('SIP/2.0 401 Unauthorized\r\n'
                   'WWW-Authenticate: Digest realm="ims", nonce="n"\r\n'
                   'Security-Server: ipsec-3gpp;alg=hmac-sha-1-96\r\n\r\n')
        appended = apply_ops_text(missing, {"headers": [
            {"param": {"hf": "WWW-Authenticate", "name": "qop", "value": "auth"}},
            {"param": {"hf": "Security-Server", "name": "ealg", "value": "null"}},
        ]})
        self.assertIn('WWW-Authenticate: Digest realm="ims", nonce="n", qop=auth', appended)
        self.assertIn("Security-Server: ipsec-3gpp;alg=hmac-sha-1-96;ealg=null", appended)
        snippet = render({"id": "append", "headers": [
            {"param": {"hf": "WWW-Authenticate", "name": "qop", "value": "auth"}},
            {"param": {"hf": "Security-Server", "name": "ealg", "value": "null"}},
        ]})
        self.assertIn('+ ", qop=auth"', snippet)
        self.assertIn('+ ";ealg=null"', snippet)

        first_parameter = render({"id": "first-digest-param", "headers": [
            {"param": {"hf": "WWW-Authenticate", "name": "algorithm", "value": "MD5"}},
        ]})
        self.assertIn(r"Digest[[:blank:]]+algorithm[[:blank:]]*=", first_parameter)
        self.assertIn(r"\1algorithm=MD5", first_parameter)
        self.assertNotIn('+ ";algorithm=MD5"', first_parameter)

    def test_kamailio_chain_reads_materialized_current_header_after_each_operation(self):
        case = {"id": "chain", "headers": [
            {"param": {"hf": "WWW-Authenticate", "name": "algorithm", "value": "MD5"}},
            {"param": {"hf": "WWW-Authenticate", "name": "nonce", "value": "n2"}},
            {"subst": {"hf": "WWW-Authenticate", "re": "realm=", "to": "realm=changed-"}},
        ]}
        snippet = render(case)
        snapshots = [snippet.index(f"$var(imseption_hdr_{index}) = $hdr(WWW-Authenticate);")
                     for index in range(3)]
        materialized = [snippet.index("msg_apply_changes();", point) for point in snapshots]
        self.assertLess(snippet.index("msg_apply_changes();"), snapshots[0])
        self.assertLess(materialized[0], snapshots[1])
        self.assertLess(materialized[1], snapshots[2])
        self.assertIn(r"/gi});", snippet)
        self.assertIn(r"/g});", snippet)
        self.assertNotIn("assign_hf_value(", snippet)
        self.assertNotIn("remove_hf_idx(", snippet)
        self.assertNotIn("while (", snippet)
        self.assertEqual(snippet.count('remove_hf("WWW-Authenticate");'), 4)
        register = Path("pcscf/route/register.cfg").read_text(encoding="utf-8")
        strip = register.index('re.subst,/(, *)?(ck|ik)')
        mutate = register.index("route(IMSEPTION_MUTATE);")
        self.assertLess(strip, mutate)

    def test_status_reason_backslashes_are_literal_in_offline_output(self):
        output = apply_ops_text(
            "SIP/2.0 401 Unauthorized\r\n\r\n",
            {"headers": [{"status": {"code": 420, "reason": r"Bad \\reason"}}]},
        )
        self.assertEqual(output, "SIP/2.0 420 Bad \\\\reason\r\n\r\n")

    def test_set_challenge_cannot_reintroduce_ck_or_ik(self):
        output = apply_ops_text(SAMPLE_401, {"headers": [
            {"set": {"hf": "WWW-Authenticate", "value": 'Digest realm="safe", ck="clear", ik="clear"'}},
        ]})
        self.assertEqual(output.count("WWW-Authenticate:"), 1)
        self.assertNotRegex(output, r"(?i)\b(?:ck|ik)\s*=")

    def test_param_replaces_every_occurrence_and_subst_only_changes_value(self):
        reply = ('SIP/2.0 401 Unauthorized\r\n'
                 'WWW-Authenticate: Digest realm="ims", nonce="a,b c", nonce="second"\r\n\r\n')
        case = {"headers": [
            {"param": {"hf": "WWW-Authenticate", "name": "nonce", "value": "new"}},
            {"subst": {"hf": "WWW-Authenticate", "re": "Digest", "to": "Changed"}},
        ]}
        expected = ('SIP/2.0 401 Unauthorized\r\n'
                    'WWW-Authenticate: Changed realm="ims", nonce=new, nonce=new\r\n\r\n')
        self.assertEqual(apply_ops_text(reply, case), expected)
        self.assertEqual(expected.count("WWW-Authenticate:"), 1)

    def test_no_reply_exits_request_without_reply_relay(self):
        snippet = render({"id": "silent", "flow": ["no_reply"]})
        request_route = snippet.split("route[IMSEPTION_REQ]", 1)[1]
        self.assertIn("exit;", request_route)
        self.assertNotIn("send_reply", request_route)
        self.assertNotIn("t_relay", request_route)
        self.assertIn("$sht(imseption_attempts=>$si) == 1", request_route)
        register = Path("pcscf/route/register.cfg").read_text(encoding="utf-8")
        self.assertIn("if ($sht(imseption_last_register=>$si) != $var(imseption_request_id))", register)

    def test_direct_200_flow_logs_the_final_response_for_the_oracle(self):
        snippet = render({"id": "early", "flow": ["skip_challenge_reply_200"]})
        request_route = snippet.split("route[IMSEPTION_REQ]", 1)[1]
        self.assertLess(request_route.index("reply status=200"), request_route.index('send_reply("200", "OK")'))

    def test_direct_200_carries_the_headers_of_a_successful_registration(self):
        snippet = render({"id": "early", "flow": ["skip_challenge_reply_200"]})
        request_route = snippet.split("route[IMSEPTION_REQ]", 1)[1]
        reply_at = request_route.index('send_reply("200", "OK")')
        # Without a binding and a route set the UE discards the registration and registers again.
        self.assertLess(request_route.index('pcscf_save_pending("pcscf_location")'), reply_at)
        for header in ("Contact: $ct;expires=", "P-Associated-URI: <$tu>",
                       "Service-Route: <sip:scscf.$td:6060;lr>", "Path: <sip:term@$var(imseption_local);lr>"):
            appended = f'append_to_reply("{header}'
            self.assertIn(appended, request_route)
            self.assertLess(request_route.index(appended), reply_at)
        # The reply establishes no security association, so it must not require one.
        self.assertNotIn("Require: sec-agree", request_route)

    def test_install_restore_refreshes_originals_and_preferred_alg_is_optional(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            route = root / "pcscf" / "route"
            route.mkdir(parents=True)
            original_config = (
                'modparam("ims_ipsec_pcscf", "ipsec_preferred_ealg", "null")\n'
                'modparam("htable", "htable", "imseption_attempts=>size=8;autoexpire=1800;")\n'
            )
            original_register = "route[REGISTER] { route(IMSEPTION_REQ); }\n"
            (root / "pcscf" / "kamailio_pcscf.cfg").write_text(original_config)
            (route / "register.cfg").write_text(original_register)
            backup = root / "backup"
            no_alg = install({"id": "case"}, root, backup, restart=False)
            self.assertIsNone(no_alg["modparams"]["ipsec_preferred_alg"])
            self.assertNotIn('"ipsec_preferred_alg"', (root / "pcscf" / "kamailio_pcscf.cfg").read_text())
            self.assertTrue(restore(root, backup, restart=False))
            changed_register = original_register + "# user edit\n"
            (route / "register.cfg").write_text(changed_register)
            (root / "pcscf" / "kamailio_pcscf.cfg").write_text(original_config + "# user config edit\n")
            installed = install({"id": "alg", "sa": {"preferred_alg": "hmac-md5-96"}}, root, backup, restart=False)
            self.assertEqual(installed["modparams"]["ipsec_preferred_alg"], "hmac-md5-96")
            self.assertIn('modparam("ims_ipsec_pcscf", "ipsec_preferred_alg", "hmac-md5-96")',
                          (root / "pcscf" / "kamailio_pcscf.cfg").read_text())
            self.assertTrue(restore(root, backup, restart=False))
            self.assertEqual((root / "pcscf" / "kamailio_pcscf.cfg").read_text(), original_config + "# user config edit\n")
            self.assertEqual((route / "register.cfg").read_text(), changed_register)
            self.assertEqual((route / "imseption_mutate.cfg").read_text(), BASELINE)

    def test_extra_listen_port_lasts_until_restore(self):
        # KT_KR registers to port 5080: the P-CSCF listens there for the run, on every 5060 socket.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pcscf" / "route").mkdir(parents=True)
            (root / "pcscf" / "kamailio_pcscf.cfg").write_text(
                'modparam("ims_ipsec_pcscf", "ipsec_preferred_ealg", "null")\n')
            original = ("# SIP / UDP\nlisten=udp:PCSCF_IP:5060\nlisten=udp:[PCSCF_V6_ADDR]:5060\n"
                        "#listen=udp:PCSCF_IP:5060 advertise PCSCF_PUB_IP:5060\nlisten=tcp:PCSCF_IP:5060\n")
            listen = root / "pcscf" / "pcscf.cfg"
            listen.write_text(original)
            backup = root / "backup"
            self.assertEqual(listen_also(root, backup, [5080]), [5080])
            self.assertEqual(listen.read_text(), original + "listen=udp:PCSCF_IP:5080\n"
                             "listen=udp:[PCSCF_V6_ADDR]:5080\nlisten=tcp:PCSCF_IP:5080\n")
            self.assertEqual(listen_ports(root), {5060, 5080})
            self.assertEqual(listen_also(root, backup, [5080]), [])  # already there: nothing to reload
            install({"id": "case"}, root, backup, restart=False)
            self.assertEqual(listen_ports(root), {5060, 5080})
            self.assertTrue(restore(root, backup, restart=False))
            self.assertEqual(listen.read_text(), original)

    def test_restore_leaves_a_file_an_older_backup_did_not_track(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pcscf" / "route").mkdir(parents=True)
            (root / "pcscf" / "kamailio_pcscf.cfg").write_text(
                'modparam("ims_ipsec_pcscf", "ipsec_preferred_ealg", "null")\n')
            (root / "pcscf" / "pcscf.cfg").write_text("listen=udp:PCSCF_IP:5060\n")
            backup = root / "backup"
            install({"id": "case"}, root, backup, restart=False)
            manifest = backup / "manifest.json"
            manifest.write_text(manifest.read_text().replace('"listen": true', '"other": true'))
            self.assertTrue(restore(root, backup, restart=False))
            self.assertEqual((root / "pcscf" / "pcscf.cfg").read_text(), "listen=udp:PCSCF_IP:5060\n")


def _display_value(value):
    return f'"{value}"' if value == "random" else value


if __name__ == "__main__":
    unittest.main()
