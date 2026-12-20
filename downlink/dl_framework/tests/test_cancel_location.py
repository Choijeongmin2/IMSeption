import unittest
from unittest.mock import patch

from dl_framework.lib import cancel_location, subscriber


class TestCancelLocationReset(unittest.TestCase):
    def setUp(self):
        self.config = {"hss_change_streams_enabled": True,
                       "timeouts": {"cancel_location_wait_s": 0}}

    def test_false_true_waits_for_detach_delivery_then_clears_false(self):
        flags = []
        observed = []

        def confirm(offset):
            observed.append((offset, list(flags)))
            return flags[-1] is True

        result = cancel_location.reset(
            "001010000000001", self.config, "capture.pcap", set_flag=flags.append,
            log_offset=lambda: 17, hss_confirmation=confirm,
            capture_confirmation=lambda: flags[-1] is True,
            mme_confirmation=lambda: False,
        )
        self.assertEqual(result, "capture")
        self.assertEqual([False, True, False], flags)
        self.assertEqual(observed, [(17, [False, True])])

    def test_hss_log_alone_does_not_confirm_cancel_location_delivery(self):
        flags = []
        with patch("dl_framework.lib.cancel_location.testbed.hss_log_offset", return_value=44), \
                patch("dl_framework.lib.cancel_location.testbed.hss_log_since",
                      return_value="[hss] Cancel Location Requested for subscriber\n"), \
                patch("dl_framework.lib.cancel_location.capture.detach_request_observed", return_value=False):
            with self.assertRaisesRegex(cancel_location.CancelLocationNotDelivered,
                                        "cancel_location_not_delivered"):
                cancel_location.reset(
                    "001010000000001", self.config, "capture.pcap", set_flag=flags.append,
                    log_offset=None, hss_confirmation=None, capture_confirmation=None,
                    mme_confirmation=lambda: False,
                )
        self.assertEqual(flags, [False, True, False])

    def test_mme_detach_log_for_the_target_imsi_confirms_delivery(self):
        flags = []
        result = cancel_location.reset(
            "001010000000001", self.config, "capture.pcap", set_flag=flags.append,
            log_offset=lambda: 0, hss_confirmation=lambda _: False,
            capture_confirmation=lambda: False, mme_confirmation=lambda: True,
        )
        self.assertEqual(result, "mme_log")
        self.assertEqual(flags, [False, True, False])

    def test_mme_detach_log_must_name_the_target_imsi(self):
        with patch("dl_framework.lib.cancel_location.testbed.mme_log_since",
                   return_value=("[mme] 001010000000002 Detach Request\n"
                                 "[mme] 001010000000001 Update Location\n")):
            self.assertFalse(cancel_location._mme_detach_confirmation(
                "001010000000001", 100, self.config, None))
        with patch("dl_framework.lib.cancel_location.testbed.mme_log_since",
                   return_value="[mme] 001010000000001 Detach Request\n"):
            self.assertTrue(cancel_location._mme_detach_confirmation(
                "001010000000001", 100, self.config, None))

    def test_capture_detach_confirmation_also_completes_reset(self):
        flags = []
        result = cancel_location.reset(
            "001010000000001", self.config, "capture.pcap", set_flag=flags.append,
            log_offset=lambda: 0, hss_confirmation=lambda _: False,
            capture_confirmation=lambda: flags[-1] is True,
        )
        self.assertEqual(result, "capture")
        self.assertEqual([False, True, False], flags)

    def test_timeout_clears_cancel_flag_and_reports_timeout(self):
        flags = []
        with self.assertRaisesRegex(TimeoutError, "cancel_location_not_delivered"):
            cancel_location.reset(
                "001010000000001", self.config, "capture.pcap", set_flag=flags.append,
                log_offset=lambda: 0, hss_confirmation=lambda _: False,
                capture_confirmation=lambda: False,
                mme_confirmation=lambda: False,
            )
        self.assertEqual([False, True, False], flags)

    def test_cancel_location_requires_opt_in_change_streams(self):
        flags = []
        with self.assertRaisesRegex(RuntimeError, "IMSEPTION_HSS_CHANGE_STREAMS=1"):
            cancel_location.reset("001010000000001", {}, "capture.pcap", set_flag=flags.append)
        self.assertEqual(flags, [])

    def test_subscriber_flag_update_writes_boolean_values(self):
        commands = []

        def run(command, **kwargs):
            commands.append(command)
            return type("Result", (), {"stdout": "{}", "stderr": "", "returncode": 0})()

        subscriber.set_cancel_location("001010000000001", False, run=run, mongo_container="mongo")
        subscriber.set_cancel_location("001010000000001", True, run=run, mongo_container="mongo")
        self.assertIn("request_cancel_location:false", commands[0][-1])
        self.assertIn("request_cancel_location:true", commands[1][-1])


if __name__ == "__main__":
    unittest.main()
