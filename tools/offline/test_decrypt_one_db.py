"""Artificial two-page SQLite fixture only; never reads real WeChat data."""
import hashlib
import hmac
import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

try:
    from Crypto.Cipher import AES
except ModuleNotFoundError as exc:
    raise SystemExit(
        "缺少加密依赖 pycryptodome（模块 Crypto.Cipher）。\n"
        "请先安装：pip3 install -r tools/offline/requirements.txt\n"
        "注意：请安装 pycryptodome，不要安装已停更的旧包 pycrypto。"
    ) from exc
from decrypt_one_db import decrypt_one, ValidationError
import decrypt_one_db
import encrypt_one_db
import verified_wal_view

TABLE = "Msg_" + "1" * 32
BODY = "synthetic-only"
WAL_BODY = "fictional-committed-log-row"
KEY = bytes(range(32))
SALT = bytes(range(16, 32))


def varint(value):
    parts = [value & 127]
    value >>= 7
    while value:
        parts.append((value & 127) | 128)
        value >>= 7
    return bytes(reversed(parts))


def record(values):
    types, contents = [], []
    for value in values:
        if value is None:
            types.append(0)
            contents.append(b"")
        elif isinstance(value, int):
            types.append(4)
            contents.append(struct.pack(">i", value))
        else:
            encoded = value.encode("utf-8")
            types.append(13 + 2 * len(encoded))
            contents.append(encoded)
    serials = b"".join(varint(value) for value in types)
    header_size = len(serials) + 1
    assert header_size < 128
    return varint(header_size) + serials + b"".join(contents)


def leaf(page, offset, rowid, values):
    payload = record(values)
    cell = varint(len(payload)) + varint(rowid) + payload
    start = 4016 - len(cell)
    page[offset:offset + 8] = struct.pack(">BHHHB", 13, 0, 1, start, 0)
    page[offset + 8:offset + 10] = struct.pack(">H", start)
    page[start:4016] = cell


def fixture():
    first, second = bytearray(4096), bytearray(4096)
    first[:16] = b"SQLite format 3\0"
    first[16:24] = bytes([16, 0, 1, 1, 80, 64, 32, 32])
    for offset, value in [(24, 1), (28, 2), (40, 1), (44, 4), (56, 1), (92, 1), (96, 3040001)]:
        first[offset:offset + 4] = struct.pack(">I", value)
    sql = f"CREATE TABLE {TABLE}(local_id INTEGER PRIMARY KEY,create_time INTEGER,message_content TEXT)"
    leaf(first, 100, 1, ["table", TABLE, TABLE, 2, sql])
    leaf(second, 0, 7, [None, 1700000000, BODY])
    plain = bytes(first + second)
    return plain, encrypt_pages(plain)


def encrypt_pages(plain, salt=SALT):
    mac_key = hashlib.pbkdf2_hmac("sha512", KEY, bytes(value ^ 0x3A for value in salt), 2, 32)
    encrypted = bytearray()
    for index in range(2):
        number = index + 1
        page = plain[index * 4096:(index + 1) * 4096]
        start = 16 if number == 1 else 0
        iv = hashlib.sha256(f"artificial-page-{number}".encode()).digest()[:16]
        ciphertext = AES.new(KEY, AES.MODE_CBC, iv).encrypt(page[start:4016])
        tag = hmac.new(mac_key, ciphertext + iv + struct.pack("<I", number), hashlib.sha512).digest()
        encrypted.extend((salt if number == 1 else b"") + ciphertext + iv + tag)
    return bytes(encrypted)


class SyntheticValidation(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory(prefix="wechat-artificial-only-")
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)
        self.db = self.root / "sample.db"
        self.keys = self.root / "keys.json"
        self.out = self.root / "checked.db"
        self.report = self.root / "report.json"
        self.plain, encrypted = fixture()
        self.db.write_bytes(encrypted)
        self.write_key(KEY)

    def write_key(self, key, extra=False):
        entries = {"sample.db": {"enc_key": key.hex()}}
        if extra:
            entries["second.db"] = {"enc_key": key.hex()}
        self.keys.write_text(json.dumps({"keys": entries}))
        self.keys.chmod(0o600)

    def run_decrypt(self):
        return decrypt_one(self.db, self.keys, self.out, self.report)

    def run_decrypt_command(self):
        return subprocess.run(
            [sys.executable, "-B", str(Path(decrypt_one_db.__file__).absolute()),
             "--db", str(self.db), "--keys", str(self.keys),
             "--out", str(self.out), "--report", str(self.report)],
            capture_output=True, text=True, check=False,
        )

    def committed_encrypted_log(self, page_salt=SALT):
        changed = bytearray(self.plain[4096:])
        row = record([None, 1700000050, WAL_BODY])
        cell = varint(len(row)) + varint(8) + row
        first_cell, = struct.unpack_from(">H", changed, 5)
        offset = first_cell - len(cell)
        changed[3:7] = struct.pack(">HH", 2, offset)
        changed[10:12] = struct.pack(">H", offset)
        changed[offset:first_cell] = cell
        page = encrypt_pages(self.plain[:4096] + changed, salt=page_salt)[4096:]

        salts = (18, 72)
        header = struct.pack(">6I", 0x377F0682, 3007000, 4096, 0, *salts)
        header_sum = verified_wal_view.checksum(header, "<")
        frame = struct.pack(">4I", 2, 2, *salts)
        frame_sum = verified_wal_view.checksum(page, "<", verified_wal_view.checksum(frame[:8], "<", header_sum))
        return header + struct.pack(">2I", *header_sum) + frame + struct.pack(">2I", *frame_sum) + page

    def assert_rejected_cleanly(self):
        with self.assertRaises(ValidationError):
            self.run_decrypt()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.report.exists())
        self.assertFalse(list(self.root.glob("*.unverified")))
        self.assertFalse(list(self.root.glob(".single-db-*")))

    def test_valid_sample_and_private_report(self):
        result = self.run_decrypt()
        self.assertEqual(self.out.read_bytes(), self.plain)
        self.assertEqual(result["authenticated_pages"], 2)
        self.assertFalse(result["wal_applied"])
        self.assertEqual(result["message_table_count"], 1)
        text = self.report.read_text()
        self.assertNotIn(TABLE, text)
        self.assertNotIn(BODY, text)
        self.assertNotIn(KEY.hex(), text)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.report.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        with sqlite3.connect(self.out.as_uri() + "?mode=ro&immutable=1", uri=True) as db:
            self.assertEqual(db.execute(f"SELECT * FROM {TABLE}").fetchall(), [(7, 1700000000, BODY)])

    def test_wrong_key(self):
        self.write_key(bytes(reversed(KEY)))
        self.assert_rejected_cleanly()

    def test_corrupted_second_page(self):
        data = bytearray(self.db.read_bytes())
        data[4096 + 100] ^= 1
        self.db.write_bytes(data)
        self.assert_rejected_cleanly()

    def test_direct_decryption_rejects_real_commit_and_corrupt_wal(self):
        wal = self.db.with_name(self.db.name + "-wal")
        committed = self.committed_encrypted_log()
        before = self.db.read_bytes()
        for data in (committed, committed[:-1]):
            with self.subTest(wal_size=len(data)):
                wal.write_bytes(data)
                result = self.run_decrypt_command()
                self.assertEqual(result.returncode, 2, result.stderr)
                status = json.loads(result.stdout)
                self.assertFalse(status["verified"])
                self.assertEqual(status["error_code"], "database_has_unmerged_wal")
                self.assertIn("写入日志", status["error"])
                self.assertIn("verified_wal_view.py", status["error"])
                self.assertFalse(self.out.exists())
                self.assertFalse(self.report.exists())
                self.assertFalse(list(self.root.glob(".single-db-*")))
                self.assertEqual(self.db.read_bytes(), before)
                self.assertEqual(wal.read_bytes(), data)

        wal.write_bytes(committed)
        wal.with_name(wal.name + "-pair.json").write_text(json.dumps({
            "databaseSha256": hashlib.sha256(before).hexdigest(),
            "walSha256": hashlib.sha256(committed).hexdigest(),
        }))
        merged = self.root / "merged" / self.db.name
        out, summary = verified_wal_view.view(self.db, merged)
        self.assertEqual(out, merged)
        self.assertEqual(summary["last_committed_frame"], 1)
        self.assertTrue(decrypt_one(out, self.keys, self.out, self.report)["verified"])
        with contextlib.closing(sqlite3.connect(self.out.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            self.assertEqual(db.execute(f"SELECT message_content FROM {TABLE} ORDER BY local_id").fetchall(),
                             [(BODY,), (WAL_BODY,)])
        self.assertEqual(self.db.read_bytes(), before)
        self.assertEqual(wal.read_bytes(), committed)

    def test_encrypted_wal_without_pair_must_pass_page_authentication(self):
        wal = self.db.with_name(self.db.name + "-wal")
        original = self.db.read_bytes()
        for salt in (SALT, bytes(range(64, 80))):
            with self.subTest(same_database_salt=salt == SALT):
                data = self.committed_encrypted_log(page_salt=salt)
                wal.write_bytes(data)
                candidate = self.root / "staged" / self.db.name
                out, summary = verified_wal_view.view(self.db, candidate)
                self.assertEqual(out, candidate)
                self.assertEqual(summary["last_committed_frame"], 1)
                if salt == SALT:
                    self.assertTrue(decrypt_one(out, self.keys, self.out, self.report)["verified"])
                    with contextlib.closing(sqlite3.connect(self.out.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                        self.assertEqual(db.execute(f"SELECT message_content FROM {TABLE} ORDER BY local_id").fetchall(),
                                         [(BODY,), (WAL_BODY,)])
                    self.out.unlink()
                    self.report.unlink()
                else:
                    with self.assertRaisesRegex(ValidationError, "page_authentication_failed"):
                        decrypt_one(out, self.keys, self.out, self.report)
                    self.assertFalse(self.out.exists())
                    self.assertFalse(self.report.exists())
                candidate.unlink()
                self.assertEqual(self.db.read_bytes(), original)
                self.assertEqual(wal.read_bytes(), data)

    def test_empty_or_linked_wal_has_distinct_behavior(self):
        wal = self.db.with_name(self.db.name + "-wal")
        wal.symlink_to(self.root / "missing-log")
        result = self.run_decrypt_command()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["error_code"], "database_has_unmerged_wal")
        self.assertFalse(self.out.exists())
        self.assertFalse(self.report.exists())
        wal.unlink()
        wal.touch()
        self.assertTrue(self.run_decrypt()["verified"])
        self.assertEqual(self.out.read_bytes(), self.plain)

    def test_wal_appearing_during_verification_prevents_publication(self):
        wal = self.db.with_name(self.db.name + "-wal")
        original_report = decrypt_one_db.sqlite_report

        def add_log_before_publication(path):
            report = original_report(path)
            wal.write_bytes(b"fictional log")
            return report

        with mock.patch.object(decrypt_one_db, "sqlite_report", side_effect=add_log_before_publication):
            with self.assertRaisesRegex(ValidationError, "database_has_unmerged_wal"):
                self.run_decrypt()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.report.exists())
        self.assertFalse(list(self.root.glob(".single-db-*")))

    def test_user_symlinks_and_parent_traversal_are_rejected(self):
        plain = self.root / "plain.db"
        plain.write_bytes(self.plain)
        directory = self.root / "files"
        directory.mkdir()
        # A directory with a system-alias name is still untrusted below the root.
        alias = self.root / "tmp"
        alias.symlink_to(directory)
        linked_input = self.root / "linked-input.db"
        linked_input.symlink_to(self.db)
        linked_output = self.root / "linked-output.db"
        target = directory / "untouched.db"
        target.write_bytes(b"fictional original output")
        linked_output.symlink_to(target)
        operations = (
            (decrypt_one_db.ValidationError, self.db,
             lambda db, out: decrypt_one(db, self.keys, out, self.report)),
            (encrypt_one_db.ValidationError, plain,
             lambda db, out: encrypt_one_db.encrypt_one(db, self.db, self.keys, out, self.report)),
            (ValueError, self.db, verified_wal_view.view),
        )
        for error, valid_input, operation in operations:
            for label, db, out in (
                ("input link", linked_input, self.out),
                ("input parent link", alias / target.name, self.out),
                ("output link", valid_input, linked_output),
                ("output parent link", valid_input, alias / self.out.name),
                ("parent traversal", directory / ".." / valid_input.name, self.out),
            ):
                with self.subTest(operation=operation, case=label):
                    with self.assertRaisesRegex(error, "symlink_or_parent_traversal_not_allowed"):
                        operation(db, out)
        self.assertTrue(linked_output.is_symlink())
        self.assertEqual(target.read_bytes(), b"fictional original output")
        self.assertFalse(self.report.exists())
        self.assertFalse(self.out.exists())
        self.assertFalse((directory / self.out.name).exists())

    def test_truncated_page(self):
        self.db.write_bytes(self.db.read_bytes()[:-1])
        self.assert_rejected_cleanly()

    def test_authenticated_but_invalid_sqlite(self):
        plain = bytearray(self.plain)
        # An authentic encrypted page with an impossible B-tree cell count.
        plain[4096 + 3:4096 + 5] = b"\xff\xff"
        self.db.write_bytes(encrypt_pages(bytes(plain)))
        self.assert_rejected_cleanly()

    def test_multiple_keys(self):
        self.write_key(KEY, extra=True)
        self.assert_rejected_cleanly()

    def test_report_publication_failure_cleans_output(self):
        real_link = os.link
        calls = 0

        def fail_second_link(source, destination):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("artificial publication failure")
            return real_link(source, destination)

        with mock.patch.object(decrypt_one_db.os, "link", side_effect=fail_second_link):
            with self.assertRaises(OSError):
                self.run_decrypt()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.report.exists())
        self.assertFalse(list(self.root.glob(".single-db-*")))

    def test_termination_signal_cleans_temporary_plaintext(self):
        real_hmac = hmac.new
        calls = 0

        def interrupt_on_second_page(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                os.kill(os.getpid(), signal.SIGTERM)
            return real_hmac(*args, **kwargs)

        argv = ["decrypt_one_db.py", "--db", str(self.db), "--keys", str(self.keys),
                "--out", str(self.out), "--report", str(self.report)]
        output = io.StringIO()
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(decrypt_one_db.hmac, "new", side_effect=interrupt_on_second_page), \
                contextlib.redirect_stdout(output):
            self.assertEqual(decrypt_one_db.main(), 2)
        self.assertEqual(json.loads(output.getvalue())["error_code"], "interrupted")
        self.assertFalse(self.out.exists())
        self.assertFalse(self.report.exists())
        self.assertFalse(list(self.root.glob(".single-db-*")))

    def test_existing_output_preserved(self):
        self.out.write_bytes(b"existing artificial file")
        with self.assertRaises(ValidationError):
            self.run_decrypt()
        self.assertEqual(self.out.read_bytes(), b"existing artificial file")

    def test_key_buffers_are_zeroed_after_success_and_error(self):
        source = self.root / "plain.db"
        source.write_bytes(self.plain)
        operations = (
            (decrypt_one_db, "load_single_key", self.run_decrypt),
            (encrypt_one_db, "load_key",
             lambda: encrypt_one_db.encrypt_one(source, self.db, self.keys, self.out, self.report)),
        )
        for module, loader_name, operation in operations:
            for fail in (True, False):
                with self.subTest(operation=module.__name__, fail=fail):
                    loader = getattr(module, loader_name)
                    original_hmac = hmac.new
                    loaded = []

                    def capture_key(*args):
                        key = loader(*args)
                        loaded.append(key)
                        return key

                    def capture_derived(key, *args):
                        loaded.append(key)
                        if fail:
                            raise OSError("fictional failure after key derivation")
                        return original_hmac(key, *args)

                    with mock.patch.object(module, loader_name, side_effect=capture_key), \
                            mock.patch.object(module.hmac, "new", side_effect=capture_derived):
                        if fail:
                            with self.assertRaises(OSError):
                                operation()
                            self.assertFalse(self.out.exists())
                        else:
                            operation()
                            self.out.unlink()
                            self.report.unlink()
                    self.assertGreaterEqual(len(loaded), 2)
                    for secret in loaded:
                        self.assertIsInstance(secret, bytearray)
                        self.assertEqual(secret, bytes(32))


class SyntheticWAL(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="wechat-wal-fictional-")
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.database = self.snapshot("first")
        self.other = self.snapshot("second")
        self.destination = self.root / "result.db"
        self.wal = Path(str(self.database) + "-wal")
        self.shm = Path(str(self.database) + "-shm")
        self.proof = Path(str(self.wal) + "-pair.json")

    def snapshot(self, name, second_commit=False):
        db = self.root / (name + ".db")
        wal = Path(str(db) + "-wal")
        shm = Path(str(db) + "-shm")
        with contextlib.closing(sqlite3.connect(db)) as conn:
            conn.execute("PRAGMA page_size=4096")
            conn.execute("CREATE TABLE sample(body TEXT)")
            conn.execute("INSERT INTO sample VALUES (?)", (name,))
            conn.commit()
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("INSERT INTO sample VALUES (?)", ("in-log-" + name,))
            conn.execute("CREATE INDEX example ON sample(body)")
            conn.commit()
            if second_commit:
                conn.execute("INSERT INTO sample VALUES (?)", ("later-in-log-" + name,))
                conn.commit()
            files = [p.read_bytes() for p in (db, wal, shm)]
        for path, data in zip((db, wal, shm), files):
            path.write_bytes(data)
        self.record_pair(db)
        return db

    def record_pair(self, db):
        wal = Path(str(db) + "-wal")
        Path(str(wal) + "-pair.json").write_text(json.dumps({
            "databaseSha256": hashlib.sha256(db.read_bytes()).hexdigest(),
            "walSha256": hashlib.sha256(wal.read_bytes()).hexdigest(),
        }))

    def assert_rejected(self):
        files = [self.database, self.wal, self.shm]
        before = [p.read_bytes() for p in files]
        with self.assertRaisesRegex(ValueError, "写入日志"):
            verified_wal_view.view(self.database, self.destination)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob(".wal-analysis-*")))
        self.assertEqual([p.read_bytes() for p in files], before)

    def test_committed_rows_visible_with_pair_record(self):
        files = [self.database, self.wal, self.shm, self.proof]
        before = [p.read_bytes() for p in files]
        out, result = verified_wal_view.view(self.database, self.destination)
        self.assertEqual(out, self.destination)
        self.assertGreater(result["last_committed_frame"], 0)
        with contextlib.closing(sqlite3.connect(out.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            self.assertEqual(db.execute("SELECT body FROM sample ORDER BY rowid").fetchall(),
                             [("first",), ("in-log-first",)])
        self.assertEqual([p.read_bytes() for p in files], before)

    def test_wrong_log_or_complete_foreign_pair_is_rejected(self):
        for suffix in ("-wal", "-shm"):
            Path(str(self.database) + suffix).write_bytes(Path(str(self.other) + suffix).read_bytes())
        self.assert_rejected()
        self.proof.write_bytes(Path(str(self.other) + "-wal-pair.json").read_bytes())
        self.assert_rejected()

    def test_checkpoint_tails_are_skipped_without_pair_record(self):
        self.proof.unlink()
        original_wal = self.wal.read_bytes()
        frame_size = verified_wal_view.FRAME_SIZE
        salt, = struct.unpack_from(">I", original_wal, 16)
        old_frame = bytearray(original_wal[32:32 + frame_size - 97])
        struct.pack_into(">I", old_frame, 8, (salt - 1) & 0xffffffff)
        self.wal.write_bytes(original_wal + old_frame)
        out, summary = verified_wal_view.view(self.database, self.destination)
        self.assertEqual(summary["tail"], "older generation")
        with contextlib.closing(sqlite3.connect(out.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            self.assertEqual(db.execute("SELECT body FROM sample ORDER BY rowid").fetchall(),
                             [("first",), ("in-log-first",)])
        self.destination.unlink()
        original_shm = self.shm.read_bytes()
        self.shm.unlink()
        with self.assertRaisesRegex(ValueError, "旧尾"):
            verified_wal_view.view(self.database, self.destination)
        self.record_pair(self.database)
        with self.assertRaisesRegex(ValueError, "旧尾"):
            verified_wal_view.view(self.database, self.destination)
        self.assertFalse(self.destination.exists())
        self.proof.unlink()
        self.shm.write_bytes(original_shm)

        reset = bytearray(original_wal)
        struct.pack_into(">I", reset, 16, (salt + 1) & 0xffffffff)
        endian = ">" if reset[3] == 0x83 else "<"
        struct.pack_into(">2I", reset, 24, *verified_wal_view.checksum(reset[:24], endian))
        self.wal.write_bytes(reset)
        index = bytearray(self.shm.read_bytes())
        head = bytearray(index[:48])
        head[32:40] = reset[16:24]
        struct.pack_into("<4I", head, 16, 0, 0, 0, 0)
        struct.pack_into("<2I", head, 40, *verified_wal_view.checksum(head[:40], "<"))
        index[:96] = head * 2
        self.shm.write_bytes(index)
        out, summary = verified_wal_view.view(self.database, self.destination)
        self.assertEqual(summary["last_committed_frame"], 0)
        self.assertEqual(out.read_bytes(), self.database.read_bytes())
        self.assertEqual(self.wal.read_bytes(), reset)
        out.unlink()
        self.wal.write_bytes(reset[:32])
        self.shm.unlink()
        with self.assertRaisesRegex(ValueError, "写入日志"):
            verified_wal_view.view(self.database, self.destination)
        self.shm.write_bytes(index)
        out, summary = verified_wal_view.view(self.database, self.destination)
        self.assertEqual(summary["last_committed_frame"], 0)
        self.assertEqual(out.read_bytes(), self.database.read_bytes())

    def test_salt_corruption_never_discards_a_committed_wal(self):
        db = self.snapshot("two-commits", second_commit=True)
        wal = db.with_name(db.name + "-wal")
        shm = db.with_name(db.name + "-shm")
        index = shm.read_bytes()
        wal.with_name(wal.name + "-pair.json").unlink()
        shm.unlink()
        before = db.read_bytes()
        original = wal.read_bytes()
        frame_size = verified_wal_view.FRAME_SIZE
        first_commit = next(offset for offset in range(32, len(original), frame_size)
                            if struct.unpack_from(">I", original, offset + 4)[0])
        after_commit = first_commit + frame_size
        self.assertLess(after_commit, len(original))
        out, _ = verified_wal_view.view(db, self.destination)
        with contextlib.closing(sqlite3.connect(out.as_uri() + "?mode=ro&immutable=1", uri=True)) as connection:
            self.assertEqual(connection.execute("SELECT body FROM sample ORDER BY rowid").fetchall(),
                             [("two-commits",), ("in-log-two-commits",), ("later-in-log-two-commits",)])
        out.unlink()

        for offset in (32, after_commit):
            with self.subTest(frame_offset=offset):
                damaged = bytearray(original)
                damaged[offset + 12] ^= 1
                wal.write_bytes(damaged)
                with self.assertRaisesRegex(ValueError, "写入日志"):
                    verified_wal_view.view(db, self.destination)
                self.assertFalse(self.destination.exists())
                self.assertEqual(db.read_bytes(), before)
                self.assertEqual(wal.read_bytes(), damaged)
        # This index still corroborates the first commit, so the frame's checksum must catch the damage.
        header = bytearray(index[:48])
        struct.pack_into("<4I", header, 16, (after_commit - 32) // frame_size,
                         *struct.unpack_from(">I", original, first_commit + 4),
                         *struct.unpack_from(">2I", original, first_commit + 16))
        struct.pack_into("<2I", header, 40, *verified_wal_view.checksum(header[:40], "<"))
        shm.write_bytes(header * 2 + index[96:])
        with self.assertRaisesRegex(ValueError, "写入日志"):
            verified_wal_view.view(db, self.destination)
        self.assertFalse(self.destination.exists())

    def test_native_sqlite_restarts_wal_without_checkpointing_new_commit(self):
        db = self.root / "sqlite-restart.db"
        with contextlib.closing(sqlite3.connect(db)) as conn:
            conn.execute("PRAGMA page_size=4096")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("CREATE TABLE fixture(id INTEGER PRIMARY KEY, body BLOB)")
            conn.executemany("INSERT INTO fixture(body) VALUES(?)", [(bytes(3600),)] * 18)
            conn.commit()
            rc, frames, written = conn.execute("PRAGMA wal_checkpoint(RESTART)").fetchone()
            self.assertEqual(rc, 0)
            self.assertEqual(frames, written)
            conn.execute("UPDATE fixture SET body=? WHERE id=1", (b"\x01" + bytes(3599),))
            conn.commit()
            out, summary = verified_wal_view.view(db, self.destination)
            self.assertEqual(summary["saved_index"], "matches")
            self.assertGreater(summary["last_committed_frame"], 0)
            with contextlib.closing(sqlite3.connect(out.as_uri() + "?mode=ro&immutable=1", uri=True)) as checked:
                self.assertEqual(checked.execute("SELECT COUNT(*) FROM fixture").fetchone(), (18,))
                self.assertEqual(checked.execute("SELECT substr(body, 1, 1) FROM fixture WHERE id=1").fetchone(),
                                 (b"\x01",))

    def test_invalid_frame_tail_and_shared_index_are_rejected(self):
        original_wal, original_shm = self.wal.read_bytes(), self.shm.read_bytes()
        salt = bytearray(original_wal)
        salt[40] ^= 1
        crc = bytearray(original_wal)
        crc[48] ^= 1
        uncommitted = bytearray(original_wal[:32 + verified_wal_view.FRAME_SIZE])
        uncommitted[36:40] = bytes(4)
        endian = ">" if uncommitted[3] == 0x83 else "<"
        checksum = verified_wal_view.checksum
        seed = checksum(uncommitted[:24], endian)
        seed = checksum(uncommitted[32:40], endian, seed)
        seed = checksum(uncommitted[56:], endian, seed)
        uncommitted[48:56] = struct.pack(">2I", *seed)
        for invalid in (salt, crc, original_wal[:-1], uncommitted):
            with self.subTest(wal_size=len(invalid)):
                self.wal.write_bytes(invalid)
                self.record_pair(self.database)
                self.assert_rejected()
        self.wal.write_bytes(original_wal)
        self.record_pair(self.database)
        self.shm.write_bytes(original_shm[:80])
        self.assert_rejected()


if __name__ == "__main__":
    unittest.main(verbosity=2)
