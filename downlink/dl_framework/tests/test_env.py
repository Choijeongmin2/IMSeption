import tempfile
import unittest
from pathlib import Path

from dl_framework.lib.env import read_env, write_env


class TestEnv(unittest.TestCase):
    def test_update_preserves_comments_and_unrelated_values(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".env"
            original = "# keep this comment\nOTHER=value\nUE1_IMSI=old # retain inline note\n"
            path.write_text(original, encoding="utf-8")
            write_env(path, {"UE1_IMSI": "new", "MCC": "450"})
            output = path.read_text(encoding="utf-8")
            self.assertIn("# keep this comment", output)
            self.assertIn("OTHER=value", output)
            self.assertIn("UE1_IMSI=new # retain inline note", output)
            self.assertIn("MCC=450", output)
            self.assertEqual(read_env(path)["UE1_IMSI"], "new")


if __name__ == "__main__":
    unittest.main()
