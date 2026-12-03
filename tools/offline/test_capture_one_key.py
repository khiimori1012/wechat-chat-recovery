#!/usr/bin/env python3
"""Synthetic unit tests for capture_one_key.py (no LLDB or real WeChat required)."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_one_key


def make_synthetic_encrypted_page(key: bytes, salt: bytes) -> bytes:
    assert len(key) == 32 and len(salt) == 16
    body = bytes((i * 37 + 11) % 256 for i in range(4016))
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", key, mac_salt, 2, 32)
    tag = hmac.new(mac_key, body + b"\x01\x00\x00\x00", hashlib.sha512).digest()
    return salt + body + tag


class CaptureOneKeyTests(unittest.TestCase):
    def test_verified_accepts_valid_page_and_rejects_mismatch(self):
        key = bytes(range(32))
        salt = bytes(range(100, 116))
        page = make_synthetic_encrypted_page(key, salt)
        self.assertTrue(capture_one_key.verified(key, page))
        self.assertFalse(capture_one_key.verified(bytes(reversed(range(32))), page))
        corrupted = bytearray(page)
        corrupted[100] ^= 0x01
        self.assertFalse(capture_one_key.verified(key, bytes(corrupted)))
        self.assertFalse(capture_one_key.verified(key[:-1], page))
        self.assertFalse(capture_one_key.verified(key, page[:-1]))

    def test_load_single_encrypted_sample_enforces_exact_one_encrypted_file(self):
        key = bytes(range(1, 33))
        salt = bytes(range(16))
        page = make_synthetic_encrypted_page(key, salt)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sample"
            root.mkdir(mode=0o700)

            with self.assertRaises(RuntimeError):
                capture_one_key.load_single_encrypted_sample(root)

            db1 = root / "message_0.db"
            db1.write_bytes(page)
            rows = capture_one_key.load_single_encrypted_sample(root)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], "message_0.db")
            self.assertEqual(rows[0][1], page)

            db2 = root / "message_1.db"
            db2.write_bytes(page)
            with self.assertRaises(RuntimeError):
                capture_one_key.load_single_encrypted_sample(root)

    def test_load_single_encrypted_sample_rejects_plaintext_truncated_and_symlink(self):
        key = bytes(range(2, 34))
        salt = bytes(range(16, 32))
        page = make_synthetic_encrypted_page(key, salt)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            plain_dir = base / "plain"
            plain_dir.mkdir(mode=0o700)
            (plain_dir / "message_0.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * (4096 - 16))
            with self.assertRaises(RuntimeError):
                capture_one_key.load_single_encrypted_sample(plain_dir)

            short_dir = base / "short"
            short_dir.mkdir(mode=0o700)
            (short_dir / "message_0.db").write_bytes(page[:1024])
            with self.assertRaises(RuntimeError):
                capture_one_key.load_single_encrypted_sample(short_dir)

            real_db = base / "real.db"
            real_db.write_bytes(page)
            link_dir = base / "linked"
            link_dir.mkdir(mode=0o700)
            (link_dir / "message_0.db").symlink_to(real_db)
            with self.assertRaises(RuntimeError):
                capture_one_key.load_single_encrypted_sample(link_dir)

    def test_private_json_enforces_permissions_no_overwrite_and_no_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            priv = base / "priv"
            priv.mkdir(mode=0o700)
            out = priv / "one-db-key.json"
            payload = {"keys": {"message_0.db": {"enc_key": "00" * 32}}}

            capture_one_key.private_json(out, payload)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8")), payload)

            with self.assertRaises(RuntimeError):
                capture_one_key.private_json(out, payload)

            pub = base / "pub"
            pub.mkdir(mode=0o755)
            os.chmod(pub, 0o755)
            with self.assertRaises(RuntimeError):
                capture_one_key.private_json(pub / "out.json", payload)

            link_out = priv / "link.json"
            link_out.symlink_to(priv / "target.json")
            with self.assertRaises(RuntimeError):
                capture_one_key.private_json(link_out, payload)

            with self.assertRaises(RuntimeError):
                capture_one_key.private_json(str(priv / ".." / "priv" / "escape.json"), payload)


if __name__ == "__main__":
    unittest.main(verbosity=2)
