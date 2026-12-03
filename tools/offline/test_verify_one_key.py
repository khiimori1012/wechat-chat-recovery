"""Exercise offline key verification with synthetic data only."""
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_decrypt_one_db import fixture, KEY
from verify_one_key import ValidationError, verified, verify_one


class KeyVerification(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="wechat-offline-key-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "message_0.db"
        self.keys = self.root / "keys.json"
        self.report = self.root / "private" / "result.json"
        self.plain, encrypted = fixture()
        self.db.write_bytes(encrypted)
        self.keys.touch(mode=0o600)
        self.keys.write_text(json.dumps({"keys": {self.db.name: {"enc_key": KEY.hex()}}}))

    def test_first_page_authentication_rejects_wrong_key_plaintext_and_tampering(self):
        first = self.db.read_bytes()[:4096]
        damaged = bytearray(first)
        damaged[32] ^= 1
        self.assertTrue(verified(first, KEY))
        for page, key in ((first, bytes(32)), (self.plain[:4096], KEY), (first[:-1], KEY), (damaged, KEY)):
            self.assertFalse(verified(page, key))

    def test_cli_report_contains_only_result_and_has_private_permissions(self):
        script = Path(__file__).with_name("verify_one_key.py")
        result = subprocess.run(
            [sys.executable, "-B", str(script), "--db", str(self.db),
             "--keys", str(self.keys), "--report", str(self.report)],
            capture_output=True, text=True, check=True,
        )
        self.assertNotIn(KEY.hex(), result.stdout + result.stderr + self.report.read_text())
        self.assertEqual(json.loads(self.report.read_text()), {"verified": True, "authenticated_pages": 1})
        self.assertEqual(stat.S_IMODE(self.report.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.report.stat().st_mode), 0o600)

    def test_no_overwrite_and_public_output_directory_is_rejected(self):
        self.report.parent.mkdir(mode=0o755)
        self.report.parent.chmod(0o755)
        with self.assertRaisesRegex(ValidationError, "output_directory_must_be_0700"):
            verify_one(self.db, self.keys, self.report)
        self.report.parent.chmod(0o700)
        self.report.write_text("preserve")
        with self.assertRaisesRegex(ValidationError, "output_already_exists"):
            verify_one(self.db, self.keys, self.report)
        self.assertEqual(self.report.read_text(), "preserve")

    def test_single_database_and_key_permissions(self):
        original = self.keys.read_text()
        cases = (
            (json.dumps({"keys": {name: {"enc_key": KEY.hex()} for name in (self.db.name, "extra.db")}}),
             "exactly_one_key_entry_required"),
            ('{"keys":{"message_0.db":{},"message_0.db":{}}}', "invalid_key_manifest"),
            (original.replace("message_0.db", "different.db"), "key_entry_does_not_match_database"),
            (original.replace(KEY.hex(), bytes(32).hex()), "first_page_authentication_failed"),
        )
        for content, error in cases:
            with self.subTest(error=error):
                self.keys.write_text(content)
                with self.assertRaisesRegex(ValidationError, error):
                    verify_one(self.db, self.keys, self.report)
        self.keys.chmod(0o644)
        with self.assertRaisesRegex(ValidationError, "key_file_permissions_not_private"):
            verify_one(self.db, self.keys, self.report)
        self.assertFalse(self.report.parent.exists())

    def test_symlink_inputs_and_outputs(self):
        linked_db = self.root / "linked.db"
        linked_db.symlink_to(self.db)
        linked_keys = self.root / "linked.json"
        linked_keys.symlink_to(self.keys)
        linked_dir = self.root / "linked-output"
        linked_dir.symlink_to(self.report.parent)
        linked_report = self.root / "linked-report"
        linked_report.symlink_to(self.report)
        for db, keys, report in (
            (linked_db, self.keys, self.report),
            (self.db, linked_keys, self.report),
            (self.db, self.keys, linked_dir / "result.json"),
            (self.db, self.keys, linked_report),
        ):
            with self.assertRaisesRegex(ValidationError, "symlink_or_parent_traversal_not_allowed"):
                verify_one(db, keys, report)
        self.assertFalse(self.report.exists())

    def test_key_wiped_even_on_rejection(self):
        key = bytearray(KEY)
        with patch("verify_one_key.load_single_key", return_value=key), patch("verify_one_key.verified", return_value=False):
            with self.assertRaisesRegex(ValidationError, "first_page_authentication_failed"):
                verify_one(self.db, self.keys, self.report)
        self.assertEqual(key, bytes(32))


if __name__ == "__main__":
    unittest.main()
