import json
import unittest
from types import SimpleNamespace

from dl_framework.lib.subscriber import provision


class TestSubscriberProvisioning(unittest.TestCase):
    def test_builds_provision_requests_and_updates_existing_auc(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            if args[:3] == ["docker", "exec", "mongo-test"]:
                script = args[-1]
                if "findOne" in script:
                    output = json.dumps({"imsi": "450080000012345", "security": {"k": "A" * 32, "opc": "B" * 32}})
                else:
                    output = "ok"
                return SimpleNamespace(stdout=output, stderr="", returncode=0)
            method, url = args[3], args[4]
            if method == "GET":
                responses = {
                    "http://pyhss/apn/list": [{"apn_id": 1, "apn": "internet"}, {"apn_id": 2, "apn": "ims"}],
                    "http://pyhss/auc/imsi/450080000012345": {"auc_id": 3},
                    "http://pyhss/subscriber/imsi/450080000012345": {"subscriber_id": 4},
                    "http://pyhss/ims_subscriber/ims_subscriber_imsi/450080000012345": {"ims_subscriber_id": 5},
                }
                output = json.dumps(responses[url])
            elif method == "PATCH":
                output = json.dumps({"auc_id": 3})
            else:
                output = "{}"
            return SimpleNamespace(stdout=output, stderr="", returncode=0)

        result = provision(
            "450080000012345", plmn="45008", ki="A" * 32, opc="B" * 32, amf="8000",
            msisdn="12345", pyhss_api="http://pyhss", run=fake_run, mongo_container="mongo-test",
        )
        self.assertEqual(result["pyhss"], {"auc": 3, "subscriber": 4, "ims_subscriber": 5})
        mongo_calls = [call for call in calls if call[:3] == ["docker", "exec", "mongo-test"]]
        self.assertEqual(len(mongo_calls), 2)
        self.assertIn("replaceOne", mongo_calls[0][-1])
        self.assertIn('"opc":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"', mongo_calls[0][-1])
        patch_call = next(call for call in calls if call[:3] == ["curl", "-fsS", "-X"] and call[3] == "PATCH")
        self.assertEqual(patch_call[4], "http://pyhss/auc/3")
        patched = json.loads(patch_call[patch_call.index("-d") + 1])
        self.assertEqual(patched["ki"], "A" * 32)
        self.assertEqual(patched["opc"], "B" * 32)


if __name__ == "__main__":
    unittest.main()
