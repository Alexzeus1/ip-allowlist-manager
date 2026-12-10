import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from update_allowlist import read_ips, update_allow_list  # noqa: E402


class TestAllowList(unittest.TestCase):
    def test_removes_revoked_and_duplicates(self):
        updated, removed = update_allow_list(
            ["10.0.0.1", "10.0.0.2", "10.0.0.1", "10.0.0.3"], {"10.0.0.2"})
        self.assertEqual(updated, ["10.0.0.1", "10.0.0.3"])
        self.assertEqual(removed, ["10.0.0.2"])

    def test_invalid_entries_are_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "list.txt"
            f.write_text("ip_address\n10.0.0.1\n999.1.1.1\nhello\n")
            valid, invalid = read_ips(f)
        self.assertEqual(valid, ["10.0.0.1"])
        self.assertEqual(invalid, ["999.1.1.1", "hello"])


if __name__ == "__main__":
    unittest.main()
