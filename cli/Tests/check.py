"""Exercise the built command against freshly generated, fictional databases."""
import ctypes
from contextlib import closing
import fcntl
import hashlib
import hmac
import json
import os
import platform
from pathlib import Path
import plistlib
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Tools"))
import demo
from build import audit_binary

BINARY = Path(sys.argv.pop(1)).resolve()
TEST_BINARY = None
CLI_TEST_TEMP = None
TABLE_SECOND = "Msg_" + hashlib.md5(demo.SECOND.encode()).hexdigest()
TABLE_FIRST = "Msg_" + hashlib.md5(demo.FIRST.encode()).hexdigest()
TABLE_FRIEND = "Msg_" + hashlib.md5(demo.FRIEND.encode()).hexdigest()
SQLITE_HEADER = b"SQLite format 3\0"


def setUpModule():
    global CLI_TEST_TEMP
    # Keep subprocess work copies separate from other command sessions.
    CLI_TEST_TEMP = tempfile.TemporaryDirectory(prefix="wechat-chat-recovery-cli-tests-")
    unittest.addModuleCleanup(CLI_TEST_TEMP.cleanup)


def encode_varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        out.append(byte)
        if not value:
            break
    return bytes(out)


def pack_info(fields):
    out = bytearray()
    for tag, val in fields:
        out.extend(encode_varint((tag << 3) | 0))
        out.extend(encode_varint(val))
    return bytes(out)


def set_reserve_80(db_path):
    lib = ctypes.CDLL("/usr/lib/libsqlite3.dylib")
    handle = ctypes.c_void_p()
    rc = lib.sqlite3_open(bytes(db_path), ctypes.byref(handle))
    if rc != 0:
        raise RuntimeError(f"sqlite3_open failed: {rc}")
    try:
        reserve = ctypes.c_int(80)
        if lib.sqlite3_file_control(handle, b"main", 38, ctypes.byref(reserve)) != 0:
            raise RuntimeError("sqlite3_file_control RESERVE_BYTES failed")
        if lib.sqlite3_exec(handle, b"VACUUM", None, None, None) != 0:
            raise RuntimeError("VACUUM failed")
    finally:
        lib.sqlite3_close(handle)


def encrypt_page_sqlcipher4(plain_page, page_num, key, auth_key, salt, iv):
    assert len(plain_page) == 4096
    start = 16 if page_num == 1 else 0
    block = subprocess.run(
        ["/usr/bin/openssl", "enc", "-aes-256-cbc", "-nopad", "-nosalt",
         "-K", key.hex(), "-iv", iv.hex()],
        input=plain_page[start:4016],
        capture_output=True,
        check=True,
    ).stdout
    tag = hmac.digest(auth_key, block + iv + struct.pack("<I", page_num), "sha512")
    return (salt if page_num == 1 else b"") + block + iv + tag


def encrypt_db_bytes(plain_bytes, key, salt, iv_prefix="page"):
    assert len(plain_bytes) % 4096 == 0 and plain_bytes[20] == 80
    auth = hashlib.pbkdf2_hmac("sha512", key, bytes(v ^ 0x3A for v in salt), 2, 32)
    encrypted = bytearray()
    for offset in range(0, len(plain_bytes), 4096):
        n = offset // 4096 + 1
        iv = hashlib.sha256(f"{iv_prefix}-{n}".encode()).digest()[:16]
        encrypted.extend(encrypt_page_sqlcipher4(plain_bytes[offset:offset + 4096], n, key, auth, salt, iv))
    return bytes(encrypted)


def decrypt_db_bytes(enc_bytes, key):
    assert len(enc_bytes) >= 4096 and len(enc_bytes) % 4096 == 0
    salt = enc_bytes[:16]
    auth = hashlib.pbkdf2_hmac("sha512", key, bytes(v ^ 0x3A for v in salt), 2, 32)
    out = bytearray()
    ivs = []
    for offset in range(0, len(enc_bytes), 4096):
        n = offset // 4096 + 1
        page = enc_bytes[offset:offset + 4096]
        start = 16 if n == 1 else 0
        expected = hmac.digest(auth, page[start:4032] + struct.pack("<I", n), "sha512")
        if not hmac.compare_digest(expected, page[4032:4096]):
            raise AssertionError(f"HMAC mismatch on page {n}")
        iv = page[4016:4032]
        ivs.append(iv)
        plain = subprocess.run(
            ["/usr/bin/openssl", "enc", "-d", "-aes-256-cbc", "-nopad", "-nosalt",
             "-K", key.hex(), "-iv", iv.hex()],
            input=page[start:4016],
            capture_output=True,
            check=True,
        ).stdout
        decoded = (SQLITE_HEADER if n == 1 else b"") + plain + bytes(80)
        if n == 1:
            assert decoded[16:18] == b"\x10\x00" and decoded[20] == 80
        out.extend(decoded)
    return bytes(out), salt, ivs


def wal_checksum(data, big_endian, seed=(0, 0)):
    s0, s1 = seed
    fmt = ">2I" if big_endian else "<2I"
    for x, y in struct.iter_unpack(fmt, data):
        s0 = (s0 + x + s1) & 0xFFFFFFFF
        s1 = (s1 + y + s0) & 0xFFFFFFFF
    return s0, s1


def encrypt_wal_bytes(plain_wal, key, salt):
    assert len(plain_wal) >= 32
    magic, version, pg = struct.unpack_from(">3I", plain_wal, 0)
    assert magic in (0x377F0682, 0x377F0683) and version == 3007000 and pg == 4096
    big = magic == 0x377F0683
    auth = hashlib.pbkdf2_hmac("sha512", key, bytes(v ^ 0x3A for v in salt), 2, 32)
    out = bytearray(plain_wal[:32])
    running = wal_checksum(plain_wal[:24], big)
    header_salt = plain_wal[16:24]
    offset = 32
    frame_idx = 0
    while offset + 24 + 4096 <= len(plain_wal):
        fh = bytearray(plain_wal[offset:offset + 24])
        if fh[8:16] != header_salt:
            break
        page_num, _commit = struct.unpack_from(">2I", fh, 0)
        plain_page = plain_wal[offset + 24:offset + 24 + 4096]
        frame_idx += 1
        iv = hashlib.sha256(f"wal-frame-{frame_idx}-{page_num}".encode()).digest()[:16]
        enc_page = encrypt_page_sqlcipher4(plain_page, page_num, key, auth, salt, iv)
        running = wal_checksum(bytes(fh[:8]), big, running)
        running = wal_checksum(enc_page, big, running)
        struct.pack_into(">2I", fh, 16, running[0], running[1])
        out.extend(fh)
        out.extend(enc_page)
        offset += 24 + 4096
    return bytes(out)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def record_wal_pair(db):
    wal = Path(str(db) + "-wal")
    pair = Path(str(wal) + "-pair.json")
    pair.write_text(json.dumps({"databaseSha256": sha256_file(db), "walSha256": sha256_file(wal)}))
    return pair


def update_wal_index(db, wal, frame_count=None):
    index_path = Path(str(db) + "-shm")
    index = bytearray(index_path.read_bytes())
    head = bytearray(index[:48])
    if frame_count is None:
        frame_count = (len(wal) - 32) // (4096 + 24)
    if frame_count:
        pos = 32 + (frame_count - 1) * (4096 + 24)
        pages, = struct.unpack_from(">I", wal, pos + 4)
        checksum = struct.unpack_from(">2I", wal, pos + 16)
    else:
        pages, checksum = 0, (0, 0)
    struct.pack_into("<4I", head, 16, frame_count, pages, *checksum)
    head[32:40] = wal[16:24]
    struct.pack_into("<2I", head, 40, *wal_checksum(head[:40], False))
    index[:96] = head * 2
    index_path.write_bytes(index)


def test_binary():
    global TEST_BINARY
    if TEST_BINARY is None:
        temp = tempfile.TemporaryDirectory(prefix="wechat-chat-recovery-test-build-")
        unittest.addModuleCleanup(temp.cleanup)
        build = Path(__file__).resolve().parents[1] / "Tools/build.py"
        result = subprocess.run(
            [sys.executable, "-B", str(build), temp.name, "--test-hooks"],
            capture_output=True, text=True, timeout=240, check=False,
        )
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)
        TEST_BINARY = Path(temp.name) / "wechat-chat-recovery"
    return TEST_BINARY


def run_cli(args, expect_ok=True, env_extra=None, *, use_test_build=None):
    env = dict(os.environ, TMPDIR=CLI_TEST_TEMP.name)
    for name in ("WECHAT_RECOVERY_TEST_WECHAT_RUNNING", "WECHAT_RECOVERY_TEST_FAIL_STEP"):
        env.pop(name, None)
    # Write tests use the same code in the isolated build, independent of the host WeChat process.
    if use_test_build is None:
        use_test_build = args[0] in ("--apply", "--rollback")
    binary = test_binary() if use_test_build else BINARY
    if use_test_build:
        env["WECHAT_RECOVERY_TEST_WECHAT_RUNNING"] = "0"
    if env_extra:
        for k, v in env_extra.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
    result = subprocess.run(
        [str(binary), *map(str, args)],
        capture_output=True,
        timeout=60,
        check=False,
        env=env,
    )
    payload = result.stdout if expect_ok else result.stderr
    expected_rc = 0 if expect_ok else 2
    if result.returncode != expected_rc:
        raise AssertionError(
            f"CLI {args} expected rc={expected_rc}, got {result.returncode}\n"
            f"stdout={result.stdout.decode(errors='replace')}\n"
            f"stderr={result.stderr.decode(errors='replace')}"
        )
    return json.loads(payload)


def create_rich_pair(root, reserve_80=False, add_target_wal_msg=True, target_variant=0, second_commit=False):
    """Build two rich WeChat-4-shaped accounts with different Name2Id (>128), AUTOINCREMENT,
    packed_info_data, extra non-target tables, and optional active target WAL message."""
    src_root = root / (demo.FIRST + "_0001")
    dst_root = root / (demo.SECOND + "_0001")
    for base in (src_root, dst_root):
        (base / "db_storage/message").mkdir(parents=True, exist_ok=True)
        (base / "db_storage/contact").mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(base / "db_storage/contact/contact.db") as cdb:
            cdb.execute("CREATE TABLE contact(username TEXT, nick_name TEXT, remark TEXT)")
            cdb.executemany("INSERT INTO contact VALUES (?, ?, '')", demo.NAMES.items())

    src_db = src_root / "db_storage/message/message_0.db"
    dst_db = dst_root / "db_storage/message/message_0.db"

    # Source Name2Id: FIRST=1, SECOND=2, FRIEND=3
    src_first_id, src_second_id, src_friend_id = 1, 2, 3
    with sqlite3.connect(src_db) as db:
        db.execute("CREATE TABLE Name2Id(user_name TEXT)")
        db.executemany("INSERT INTO Name2Id VALUES (?)", [(demo.FIRST,), (demo.SECOND,), (demo.FRIEND,)])
        db.execute(
            f"CREATE TABLE {TABLE_SECOND}("
            "local_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, create_time INTEGER, "
            "local_type INTEGER, sort_seq INTEGER, real_sender_id INTEGER, server_seq INTEGER, "
            "status INTEGER, message_content BLOB, packed_info_data BLOB)"
        )
        t0 = demo.START
        rows = [
            # Present in both (text)
            (101, t0 + 60, 1, (t0 + 60) * 1000, src_first_id, 1001, 2, "早上好，今天去哪？",
             pack_info([(1, src_first_id), (2, src_second_id), (11, 0)])),
            (102, t0 + 120, 1, (t0 + 120) * 1000, src_second_id, 1002, 2, "去美术馆吧。",
             pack_info([(1, src_second_id), (2, src_first_id), (11, 0)])),
            # Missing in target (text from FIRST -> SECOND)
            (103, t0 + 180, 1, (t0 + 180) * 1000, src_first_id, 1003, 2, "好的，十点门口见。",
             pack_info([(1, src_first_id), (2, src_second_id), (11, 0)])),
            # Missing in target (text from SECOND -> FIRST)
            (104, t0 + 240, 1, (t0 + 240) * 1000, src_second_id, 1004, 2, "不见不散！",
             pack_info([(1, src_second_id), (2, src_first_id), (11, 0)])),
            # Missing in target (image with NULL packed_info_data)
            (105, t0 + 300, 3, (t0 + 300) * 1000, src_first_id, 1005, 2, b"<msg><img /></msg>", None),
        ]
        db.executemany(
            f"INSERT INTO {TABLE_SECOND}(local_id,server_id,create_time,local_type,sort_seq,"
            "real_sender_id,server_seq,status,message_content,packed_info_data) VALUES(NULL,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        db.execute(
            f"CREATE TABLE {TABLE_FRIEND}(local_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, "
            "create_time INTEGER, local_type INTEGER, real_sender_id INTEGER, message_content BLOB)"
        )
        db.execute(f"INSERT INTO {TABLE_FRIEND} VALUES(NULL,201,{t0 + 60},1,{src_first_id},'朋友你好')")
        db.execute(f"INSERT INTO {TABLE_FRIEND} VALUES(NULL,202,{t0 + 90},1,{src_friend_id},'你好呀')")

    # Target Name2Id: insert 140 dummy entries first so SECOND=141, FIRST=142 (>128 forces 2-byte varint!)
    dst_second_id, dst_first_id, dst_friend_id = 141, 142, 143
    with sqlite3.connect(dst_db) as db:
        db.execute("CREATE TABLE Name2Id(user_name TEXT)")
        dummies = [(f"dummy_user_{i:03d}",) for i in range(1, 141)]
        db.executemany("INSERT INTO Name2Id VALUES (?)", dummies + [(demo.SECOND,), (demo.FIRST,), (demo.FRIEND,)])
        db.execute(
            f"CREATE TABLE {TABLE_FIRST}("
            "local_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, create_time INTEGER, "
            "local_type INTEGER, sort_seq INTEGER, real_sender_id INTEGER, server_seq INTEGER, "
            "status INTEGER, message_content BLOB, packed_info_data BLOB)"
        )
        t0 = demo.START
        # Only 101 and 102 exist in target initially (with different server_seq to verify server_seq is not conflict).
        db.executemany(
            f"INSERT INTO {TABLE_FIRST}(local_id,server_id,create_time,local_type,sort_seq,"
            "real_sender_id,server_seq,status,message_content,packed_info_data) VALUES(?,?,?,?,?,?,?,?,?,?)",
            [
                (10, 101, t0 + 60, 1, (t0 + 60) * 1000, dst_first_id, 9001, 2, "早上好，今天去哪？",
                 pack_info([(1, dst_first_id), (2, dst_second_id), (11, 0)])),
                (11, 102, t0 + 120, 1, (t0 + 120) * 1000, dst_second_id, 9002, 2, "去美术馆吧。",
                 pack_info([(1, dst_second_id), (2, dst_first_id), (11, 0)])),
                # Temporary high row to advance sqlite_sequence to 500, then deleted!
                (500, 99999, t0 + 999, 1, (t0 + 999) * 1000, dst_second_id, 9999, 2, "已删占位", None),
            ],
        )
        db.execute(f"DELETE FROM {TABLE_FIRST} WHERE local_id=500")
        # Non-target tables to verify untouched byte/row integrity.
        db.execute(
            f"CREATE TABLE {TABLE_FRIEND}(local_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, "
            "create_time INTEGER, local_type INTEGER, real_sender_id INTEGER, message_content BLOB)"
        )
        db.execute(f"INSERT INTO {TABLE_FRIEND} VALUES(NULL,301,{t0 + 60},1,{dst_second_id},'非目标会话消息1')")
        db.execute(f"INSERT INTO {TABLE_FRIEND} VALUES(NULL,302,{t0 + 90},1,{dst_friend_id},'非目标会话消息2')")
        db.execute("CREATE TABLE ExtraMeta(k TEXT PRIMARY KEY, v BLOB)")
        db.execute("INSERT INTO ExtraMeta VALUES('keep_key', X'DEADBEEF01020304')")
        if target_variant:
            db.execute(f"UPDATE {TABLE_FIRST} SET message_content=? WHERE server_id=101",
                       ("另一份备份的独有消息",))

    if reserve_80:
        set_reserve_80(dst_db)

    base_plain_before_wal = dst_db.read_bytes()
    wal_info = None
    if add_target_wal_msg:
        conn = sqlite3.connect(dst_db)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            # Insert a brand-new message sitting ONLY in active -wal (not checkpointed to main db!)
            conn.execute(
                f"INSERT INTO {TABLE_FIRST}(local_id,server_id,create_time,local_type,sort_seq,"
                "real_sender_id,server_seq,status,message_content,packed_info_data) "
                "VALUES(NULL,?,?,1,?,?,9888,2,'目标刚收到的WAL新消息',?)",
                (
                    888 + target_variant,
                    demo.START + 600,
                    (demo.START + 600) * 1000,
                    dst_second_id,
                    pack_info([(1, dst_second_id), (2, dst_first_id), (11, 0)]),
                ),
            )
            conn.commit()
            if second_commit:
                conn.execute(
                    f"INSERT INTO {TABLE_FIRST}(server_id,create_time,local_type,sort_seq,real_sender_id,"
                    "server_seq,status,message_content) VALUES(889,?,1,?,?,9889,2,'虚构的第二次提交')",
                    (demo.START + 660, (demo.START + 660) * 1000, dst_second_id),
                )
                conn.commit()
            wal_path = Path(str(dst_db) + "-wal")
            shm_path = Path(str(dst_db) + "-shm")
            assert wal_path.exists() and wal_path.stat().st_size > 0
            # Snapshot main + wal + shm while WAL is active (before close triggers auto-checkpoint!)
            wal_info = (dst_db.read_bytes(), wal_path.read_bytes(), shm_path.read_bytes() if shm_path.exists() else None)
        finally:
            conn.close()
        # Restore exact uncheckpointed main + wal + shm snapshot so WAL remains active on disk.
        dst_db.write_bytes(wal_info[0])
        Path(str(dst_db) + "-wal").write_bytes(wal_info[1])
        if wal_info[2] is not None:
            Path(str(dst_db) + "-shm").write_bytes(wal_info[2])
        record_wal_pair(dst_db)

    return {
        "src_root": src_root,
        "dst_root": dst_root,
        "src_db": src_db,
        "dst_db": dst_db,
        "dst_first_id": dst_first_id,
        "dst_second_id": dst_second_id,
        "base_plain_before_wal": base_plain_before_wal,
    }


class PreviewTests(unittest.TestCase):
    """Original read-only comparison tests (all preserved)."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="wechat-chat-recovery-fixture-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        demo.make_account(self.root, demo.FIRST, demo.SECOND, False)
        demo.make_account(self.root, demo.SECOND, demo.FIRST, True)
        self.a, self.b = sorted(self.root.iterdir())
        self.shard = self.a / "db_storage/message/message_0.db"

    def run_compare(self, a=None, b=None, flags=(), success=True):
        return run_cli(["--compare", a or self.a, b or self.b, *flags], expect_ok=success)

    def test_reciprocal_duplicate_nicknames_and_repeat(self):
        def hashes():
            return {str(p.relative_to(self.root)): sha256_file(p)
                    for p in self.root.rglob("*") if p.is_file()}
        before = hashes()
        data = self.run_compare()
        self.assertEqual(data["counts"], dict(sourceTotal=12, targetTotal=6, missing=5, present=5, review=2))
        self.assertEqual(self.run_compare(), data)
        self.assertEqual(hashes(), before)
        self.assertFalse(data["writtenToWeChat"])
        self.assertFalse(data["attachmentOriginalsChecked"])
        self.assertNotIn(demo.FIRST, json.dumps(data))

    def test_contact_display_names_keep_distinct_ids(self):
        data = run_cli(["--list-chats", self.a])
        self.assertEqual(data["owner"], demo.FIRST)
        self.assertEqual(data["name"], demo.NAMES[demo.FIRST])
        self.assertEqual({x["id"] for x in data["chats"] if x["name"] == demo.NAMES[demo.SECOND]},
                         {demo.SECOND, demo.FRIEND})

    def test_manual_selection_requires_a_shared_message(self):
        with sqlite3.connect(self.shard) as db:
            db.execute(f"INSERT INTO {TABLE_FRIEND} VALUES(NULL,957,1742220000,1,2,'虚构的身份冲突')")
        self.run_compare(success=False)
        data = self.run_compare(flags=("--peer", demo.SECOND, "--target-peer", demo.FIRST))
        self.assertEqual(data["counts"]["present"], 5)
        self.run_compare(flags=("--peer", demo.FRIEND, "--target-peer", demo.FIRST), success=False)
        with sqlite3.connect(self.shard) as db:
            db.execute(f"UPDATE {TABLE_SECOND} SET message_content='无相同内容' WHERE local_type=1")
        self.run_compare(flags=("--peer", demo.SECOND, "--target-peer", demo.FIRST), success=False)

    def test_swapping_accounts(self):
        self.assertEqual(self.run_compare(self.b, self.a)["counts"],
                         dict(sourceTotal=6, targetTotal=12, missing=0, present=5, review=1))

    def test_same_account_selects_chat_explicitly(self):
        newer = self.root / "newer" / self.a.name
        shutil.copytree(self.a, newer)
        self.run_compare(self.a, newer, success=False)
        data = self.run_compare(self.a, newer, ("--peer", demo.FRIEND))
        self.assertEqual(data["counts"]["sourceTotal"], 2)
        self.assertEqual(data["counts"]["present"], 2)
        self.run_compare(self.a, newer, ("--peer", "does-not-exist"), success=False)

    def test_same_input_is_rejected(self):
        self.run_compare(self.a, self.a, success=False)

    def test_unknown_chat_in_target(self):
        path = self.b / "db_storage/message/message_0.db"
        with sqlite3.connect(path) as db:
            db.execute(f"DROP TABLE {TABLE_FIRST}")
        counts = self.run_compare()["counts"]
        self.assertEqual(counts["targetTotal"], 0)
        self.assertEqual(counts["review"], 1)

    def test_zero_and_duplicate_ids_require_review(self):
        with sqlite3.connect(self.shard) as db:
            db.execute(f"UPDATE {TABLE_SECOND} SET server_id=0 WHERE server_id=101")
            db.execute(f"UPDATE {TABLE_SECOND} SET server_id=104 WHERE server_id=103")
        self.assertEqual(self.run_compare()["counts"]["review"], 5)

    def test_committed_sqlite_log_is_used_and_preserved(self):
        db = sqlite3.connect(self.shard)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute(f"UPDATE {TABLE_SECOND} SET message_content='一条虚构修改' WHERE server_id=101")
            db.commit()
            sidecars = [self.shard, Path(str(self.shard) + "-wal"), Path(str(self.shard) + "-shm")]
            before = [p.read_bytes() for p in sidecars]
            self.assertEqual(self.run_compare()["counts"]["review"], 3)
            self.assertEqual([p.read_bytes() for p in sidecars], before)
        finally:
            db.close()

    def test_corrupt_log_and_wrong_format(self):
        Path(str(self.shard) + "-wal").write_bytes(b"invalid" * 8)
        self.run_compare(success=False)
        wrong = self.root / "phone"
        wrong.mkdir()
        (wrong / "ChatPackage").write_bytes(b"RMFH")
        self.run_compare(wrong, self.b, success=False)

    def test_wal_rejects_corruption_and_wrong_pair_record(self):
        target = create_rich_pair(self.root / "snapshot")
        other = create_rich_pair(self.root / "other", target_variant=1)
        db = target["dst_db"]
        wal = Path(str(db) + "-wal")
        shm = Path(str(db) + "-shm")
        pair = record_wal_pair(db)
        original_db, original_wal, original_shm = (p.read_bytes() for p in (db, wal, shm))
        proof = pair.read_bytes()
        other_wal = Path(str(other["dst_db"]) + "-wal")
        other_shm = Path(str(other["dst_db"]) + "-shm")
        other_proof = record_wal_pair(other["dst_db"])
        self.assertNotEqual(original_db, other["dst_db"].read_bytes())
        self.assertNotEqual(original_wal, other_wal.read_bytes())

        def reject(name):
            out = self.root / name
            err = run_cli(["--build-copy", target["src_root"], target["dst_root"], "--output", out],
                          expect_ok=False)
            self.assertIn("写入日志", err["error"])
            self.assertFalse((out / "plan.json").exists())
            self.assertEqual(db.read_bytes(), original_db)

        wal.write_bytes(other_wal.read_bytes())
        shm.write_bytes(other_shm.read_bytes())
        reject("stale-pair")
        pair.write_bytes(other_proof.read_bytes())
        reject("mixed-snapshot")

        shm.write_bytes(original_shm)
        salt_mismatch = bytearray(original_wal)
        salt_mismatch[40] ^= 1
        checksum_mismatch = bytearray(original_wal)
        checksum_mismatch[48] ^= 1
        uncommitted = bytearray(original_wal[:32 + 24 + 4096])
        uncommitted[36:40] = bytes(4)
        big_endian = uncommitted[3] == 0x83
        running = wal_checksum(uncommitted[:24], big_endian)
        running = wal_checksum(uncommitted[32:40], big_endian, running)
        running = wal_checksum(uncommitted[56:], big_endian, running)
        uncommitted[48:56] = struct.pack(">2I", *running)
        for name, invalid in (("salt", salt_mismatch), ("checksum", checksum_mismatch),
                              ("truncated", original_wal[:-1]), ("uncommitted", uncommitted)):
            with self.subTest(case=name):
                wal.write_bytes(invalid)
                record_wal_pair(db)
                reject(name)

        wal.write_bytes(original_wal)
        pair.write_bytes(proof)
        shm.write_bytes(other_shm.read_bytes())
        reject("wrong-shm")

    def test_checkpoint_tail_and_empty_generation_without_pair_record(self):
        fx = create_rich_pair(self.root / "checkpoint")
        db = fx["dst_db"]
        wal = Path(str(db) + "-wal")
        Path(str(wal) + "-pair.json").unlink()
        original = wal.read_bytes()
        # SQLite may trim the stale generation to a byte offset inside its last frame.
        old_frame = bytearray(original[32:32 + 24 + 1200])
        salt, = struct.unpack_from(">I", original, 16)
        struct.pack_into(">I", old_frame, 8, (salt - 1) & 0xffffffff)
        args = ["--compare", fx["src_root"], fx["dst_root"]]
        wal.write_bytes(original + old_frame)
        self.assertEqual(run_cli(args)["counts"]["targetTotal"], 3)
        self.assertEqual(wal.read_bytes(), original + old_frame)
        shm = Path(str(db) + "-shm")
        index = shm.read_bytes()
        shm.unlink()
        error = run_cli(args, expect_ok=False)
        self.assertIn("旧尾", error["error"])
        shm.write_bytes(index)

        reset = bytearray(original)
        struct.pack_into(">I", reset, 16, (salt + 1) & 0xffffffff)
        struct.pack_into(">2I", reset, 24, *wal_checksum(reset[:24], reset[3] == 0x83))
        wal.write_bytes(reset)
        update_wal_index(db, reset, frame_count=0)
        self.assertEqual(run_cli(args)["counts"]["targetTotal"], 2)
        self.assertEqual(wal.read_bytes(), reset)
        wal.write_bytes(reset[:32])
        shm.unlink()
        self.assertEqual(run_cli(args, expect_ok=False)["code"], "invalid_wal")
        shm.write_bytes(index)
        update_wal_index(db, reset[:32], frame_count=0)
        self.assertEqual(run_cli(args)["counts"]["targetTotal"], 2)

    def test_salt_corruption_never_discards_a_committed_wal(self):
        fixture = create_rich_pair(self.root / "two-commits", second_commit=True)
        database = fixture["dst_db"]
        wal = Path(str(database) + "-wal")
        shm = Path(str(database) + "-shm")
        index = shm.read_bytes()
        Path(str(wal) + "-pair.json").unlink()
        shm.unlink()
        before = database.read_bytes()
        original = wal.read_bytes()
        frame_size = 24 + 4096
        first_commit = next(offset for offset in range(32, len(original), frame_size)
                            if struct.unpack_from(">I", original, offset + 4)[0])
        after_commit = first_commit + frame_size
        self.assertLess(after_commit, len(original))
        accounts = [fixture["src_root"], fixture["dst_root"]]
        self.assertEqual(run_cli(["--compare", *accounts])["counts"]["targetTotal"], 4)

        for offset in (32, after_commit):
            with self.subTest(frame_offset=offset):
                damaged = bytearray(original)
                damaged[offset + 12] ^= 1
                wal.write_bytes(damaged)
                output = self.root / f"rejected-{offset}"
                error = run_cli(["--build-copy", *accounts, "--output", output], expect_ok=False)
                self.assertEqual(error["code"], "invalid_wal")
                self.assertFalse((output / "plan.json").exists())
                self.assertEqual(database.read_bytes(), before)
                self.assertEqual(wal.read_bytes(), damaged)

        # Even an index corroborating the earlier commit must not excuse a current frame's damaged salt.
        shm.write_bytes(index)
        update_wal_index(database, wal.read_bytes(), frame_count=(after_commit - 32) // frame_size)
        error = run_cli(["--compare", *accounts], expect_ok=False)
        self.assertEqual(error["code"], "invalid_wal")

    def test_native_sqlite_restart_keeps_new_commit(self):
        with closing(sqlite3.connect(self.shard)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("CREATE TABLE native_fixture(body BLOB)")
            db.executemany("INSERT INTO native_fixture VALUES(?)", [(bytes(3600),)] * 18)
            db.commit()
            busy, frames, backfilled = db.execute("PRAGMA wal_checkpoint(RESTART)").fetchone()
            self.assertEqual(busy, 0)
            self.assertGreater(frames, 1)
            self.assertEqual(frames, backfilled)
            db.execute(f"UPDATE {TABLE_SECOND} SET message_content='虚构的新一轮修改' WHERE server_id=101")
            db.commit()
            inputs = [self.shard, Path(str(self.shard) + "-wal"), Path(str(self.shard) + "-shm")]
            hashes = [sha256_file(path) for path in inputs]
            self.assertEqual(self.run_compare()["counts"]["review"], 3)
            self.assertEqual([sha256_file(path) for path in inputs], hashes)

    def test_encrypted_log_needs_a_key_first_and_rejects_foreign_pages(self):
        fx = create_rich_pair(self.root / "encrypted-log", reserve_80=True)
        db = fx["dst_db"]
        wal = Path(str(db) + "-wal")
        Path(str(wal) + "-pair.json").unlink()
        base = db.read_bytes()
        original_log = wal.read_bytes()
        key, salt = bytes(range(32)), bytes(range(16))
        encrypted = encrypt_db_bytes(base, key, salt)
        db.write_bytes(encrypted)
        wal.write_bytes(b"fictional broken log")
        args = ["--compare", fx["src_root"], fx["dst_root"]]
        missing = run_cli(args, expect_ok=False)
        self.assertEqual(missing["code"], "missing_database_key")
        self.assertIn("密钥", missing["error"])

        foreign = encrypt_wal_bytes(original_log, key, bytes(range(20, 36)))
        frame_size = 4096 + 24
        frame = next(bytearray(foreign[pos:pos + frame_size])
                     for pos in range(32, len(foreign), frame_size)
                     if struct.unpack_from(">I", foreign, pos)[0] != 1)
        struct.pack_into(">I", frame, 4, len(base) // 4096)
        big = foreign[3] == 0x83
        checksum = wal_checksum(frame[24:], big, wal_checksum(frame[:8], big, wal_checksum(foreign[:24], big)))
        struct.pack_into(">2I", frame, 16, *checksum)
        wal.write_bytes(foreign[:32] + frame)
        update_wal_index(db, wal.read_bytes())
        keys = self.root / "fictional-matching-key.json"
        keys.write_text(json.dumps({"keys": {db.name: {"enc_key": key.hex()}}}))
        output = self.root / "unsafe-copy"
        rejected = run_cli(["--build-copy", *args[1:], "--target-keys", keys, "--output", output],
                           expect_ok=False)
        self.assertEqual(rejected["code"], "decrypt_failed")
        self.assertFalse((output / "plan.json").exists())
        self.assertEqual(db.read_bytes(), encrypted)

    def test_wechat_running_hint_for_uncommitted_log(self):
        fx = create_rich_pair(self.root / "open-wechat")
        wal = Path(str(fx["dst_db"]) + "-wal")
        data = bytearray(wal.read_bytes()[:32 + 24 + 4096])
        data[36:40] = bytes(4)
        big = data[3] == 0x83
        checksum = wal_checksum(data[56:], big, wal_checksum(data[32:40], big, wal_checksum(data[:24], big)))
        struct.pack_into(">2I", data, 48, *checksum)
        wal.write_bytes(data)
        result = run_cli(["--compare", fx["src_root"], fx["dst_root"]], expect_ok=False, use_test_build=True,
                         env_extra={"WECHAT_RECOVERY_TEST_WECHAT_RUNNING": "1"})
        self.assertEqual(result["code"], "wal_uncommitted")
        self.assertIn("⌘Q", result["error"])

    def test_encrypted_copy_uses_supplied_key(self):
        set_reserve_80(self.shard)
        plain = self.shard.read_bytes()
        self.assertEqual(plain[20], 80)
        key, salt = bytes(range(32)), bytes(range(16))
        encrypted = bytearray(encrypt_db_bytes(plain, key, salt))
        self.shard.write_bytes(encrypted)
        keys = self.root / "synthetic-key.json"
        def write_key(value):
            keys.write_text(json.dumps({"keys": {self.shard.name: {"enc_key": value.hex()}}}))
        self.run_compare(success=False)
        write_key(bytes(32))
        self.run_compare(flags=("--source-keys", keys), success=False)
        write_key(key)
        self.assertEqual(self.run_compare(flags=("--source-keys", keys))["counts"]["missing"], 5)
        encrypted[-1] ^= 1
        self.shard.write_bytes(encrypted)
        self.run_compare(flags=("--source-keys", keys), success=False)


class CoreEngineAndSafetyTests(unittest.TestCase):
    """7 comprehensive test groups covering Milestone 1, Milestone 2, and 6 edge-case fixes."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="wechat-chat-recovery-engine-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.backups = self.root / "backups"
        self.plans = self.root / "plans"

    # ------------------------------------------------------------------
    # Group 1 & Group 2: Plaintext + SQLCipher 4 Full Loop + Idempotency
    # ------------------------------------------------------------------
    def test_group1_and_2_plaintext_full_loop_and_idempotency(self):
        fx = create_rich_pair(self.root / "plain", reserve_80=False, add_target_wal_msg=True)
        plan_dir = self.plans / "plain_run1"

        # Before apply: compare sees 3 missing (103, 104, 105) and 3 target rows (101, 102 + WAL 888).
        cmp_before = run_cli(["--compare", fx["src_root"], fx["dst_root"]])
        self.assertEqual(cmp_before["counts"]["missing"], 3)
        self.assertEqual(cmp_before["counts"]["targetTotal"], 3)

        plan = run_cli(["--build-copy", fx["src_root"], fx["dst_root"], "--output", plan_dir])
        self.assertTrue(plan["verified"])
        self.assertFalse(plan["targetEncrypted"])
        self.assertFalse(plan["upToDate"])
        self.assertEqual(plan["affectedShard"], "message_0.db")
        self.assertEqual(plan["counts"]["missing"], 3)
        self.assertEqual(plan["counts"]["inserted"], 3)
        self.assertEqual(plan["counts"]["skipped"], 2)
        self.assertEqual(plan["counts"]["review"], 0)
        # Fingerprint list must include main db + active wal + shm
        fp_names = {f["relativeName"] for f in plan["targetFingerprints"]}
        self.assertIn("message_0.db", fp_names)
        self.assertIn("message_0.db-wal", fp_names)

        # Apply to target
        applied = run_cli(["--apply", plan["planPath"], "--backup-root", self.backups])
        self.assertTrue(applied["applied"])
        self.assertFalse(applied["upToDate"])
        self.assertEqual(applied["writtenFiles"], 1)
        self.assertFalse(Path(str(fx["dst_db"]) + "-wal").exists())
        self.assertFalse(Path(str(fx["dst_db"]) + "-shm").exists())

        # Re-compare must report missing == 0
        cmp_after = run_cli(["--compare", fx["src_root"], fx["dst_root"]])
        self.assertEqual(cmp_after["counts"]["missing"], 0)
        self.assertEqual(cmp_after["counts"]["present"], 5)
        self.assertEqual(cmp_after["counts"]["targetTotal"], 6)  # 101,102 + WAL 888 + 103,104,105

        # Inspect rebuilt target DB directly
        with sqlite3.connect(fx["dst_db"]) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0].lower(), "delete")
            rows = {
                r[1]: r
                for r in db.execute(
                    f"SELECT local_id,server_id,create_time,local_type,real_sender_id,message_content,packed_info_data "
                    f"FROM {TABLE_FIRST}"
                ).fetchall()
            }
            self.assertEqual(set(rows.keys()), {101, 102, 103, 104, 105, 888})
            # Original rows untouched
            self.assertEqual(rows[101][0], 10)
            self.assertEqual(rows[102][0], 11)
            # WAL new message preserved!
            self.assertEqual(rows[888][5], "目标刚收到的WAL新消息")
            # AUTOINCREMENT respected (>500 sequence!)
            for sid in (103, 104, 105):
                self.assertGreater(rows[sid][0], 500)
            # real_sender_id remapped to target Name2Id (142 for FIRST, 141 for SECOND)
            self.assertEqual(rows[103][4], fx["dst_first_id"])
            self.assertEqual(rows[104][4], fx["dst_second_id"])
            self.assertEqual(rows[105][4], fx["dst_first_id"])
            # packed_info_data re-encoded with 2-byte varints for 141 & 142
            self.assertEqual(rows[103][6], pack_info([(1, fx["dst_first_id"]), (2, fx["dst_second_id"]), (11, 0)]))
            self.assertEqual(rows[104][6], pack_info([(1, fx["dst_second_id"]), (2, fx["dst_first_id"]), (11, 0)]))
            self.assertIsNone(rows[105][6])
            # Non-target tables untouched
            self.assertEqual(
                db.execute(f"SELECT server_id,message_content FROM {TABLE_FRIEND} ORDER BY server_id").fetchall(),
                [(301, "非目标会话消息1"), (302, "非目标会话消息2")],
            )
            self.assertEqual(db.execute("SELECT k,v FROM ExtraMeta").fetchall(), [("keep_key", bytes.fromhex("DEADBEEF01020304"))])

        # Group 2: Idempotent second run (inserted=0, target file hash unchanged, no extra backup)
        hash_before_repeat = sha256_file(fx["dst_db"])
        mtime_before_repeat = fx["dst_db"].stat().st_mtime_ns
        backups_before = len(run_cli(["--list-backups", "--backup-root", self.backups])["backups"])

        plan2 = run_cli(["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / "plain_run2"])
        self.assertTrue(plan2["upToDate"])
        self.assertEqual(plan2["counts"]["missing"], 0)
        self.assertEqual(plan2["counts"]["inserted"], 0)
        self.assertEqual(plan2["artifacts"], [])

        applied2 = run_cli(["--apply", plan2["planPath"], "--backup-root", self.backups])
        self.assertFalse(applied2["applied"])
        self.assertTrue(applied2["upToDate"])
        self.assertEqual(applied2["writtenFiles"], 0)
        self.assertEqual(sha256_file(fx["dst_db"]), hash_before_repeat)
        self.assertEqual(fx["dst_db"].stat().st_mtime_ns, mtime_before_repeat)
        self.assertEqual(len(run_cli(["--list-backups", "--backup-root", self.backups])["backups"]), backups_before)

    def test_group1_and_2_encrypted_sqlcipher4_with_active_wal_full_loop(self):
        fx = create_rich_pair(self.root / "enc", reserve_80=True, add_target_wal_msg=True)
        key = bytes(range(10, 42))
        salt = bytes(range(100, 116))

        # Encrypt target main DB and its active -wal with SQLCipher 4 (keeping matching -shm).
        plain_main = fx["dst_db"].read_bytes()
        wal_path = Path(str(fx["dst_db"]) + "-wal")
        plain_wal = wal_path.read_bytes()
        enc_main = encrypt_db_bytes(plain_main, key, salt, iv_prefix="orig-main")
        enc_wal = encrypt_wal_bytes(plain_wal, key, salt)
        fx["dst_db"].write_bytes(enc_main)
        wal_path.write_bytes(enc_wal)
        update_wal_index(fx["dst_db"], enc_wal)
        Path(str(wal_path) + "-pair.json").unlink()
        orig_ivs = [enc_main[o + 4016:o + 4032] for o in range(0, len(enc_main), 4096)]

        key_file = self.root / "enc_target_keys.json"
        key_file.write_text(json.dumps({"keys": {"message/message_0.db": {"enc_key": key.hex()}}}))

        # Pre-check compare sees WAL msg 888 + 3 missing
        cmp_before = run_cli(["--compare", fx["src_root"], fx["dst_root"], "--target-keys", key_file])
        self.assertEqual(cmp_before["counts"]["missing"], 3)
        self.assertEqual(cmp_before["counts"]["targetTotal"], 3)

        plan_dir = self.plans / "enc_run1"
        plan = run_cli([
            "--build-copy", fx["src_root"], fx["dst_root"],
            "--target-keys", key_file,
            "--output", plan_dir,
        ])
        self.assertTrue(plan["targetEncrypted"])
        self.assertTrue(plan["verified"])
        self.assertTrue(plan["independentDecryptionVerified"])
        self.assertEqual(plan["counts"]["inserted"], 3)
        # No plaintext copy left inside plan_dir!
        self.assertEqual(sorted(p.name for p in plan_dir.iterdir()), ["message_0.db", "plan.json"])
        copy_bytes = (plan_dir / "message_0.db").read_bytes()
        self.assertFalse(copy_bytes.startswith(SQLITE_HEADER))
        self.assertEqual(copy_bytes[:16], salt)  # Original salt preserved

        # Apply encrypted copy
        applied = run_cli(["--apply", plan["planPath"], "--backup-root", self.backups])
        self.assertTrue(applied["applied"])
        self.assertFalse(wal_path.exists())
        self.assertFalse(Path(str(fx["dst_db"]) + "-shm").exists())

        # Independent Python SQLCipher 4 decryption & verification of applied target DB
        final_enc = fx["dst_db"].read_bytes()
        plain_out, new_salt, new_ivs = decrypt_db_bytes(final_enc, key)
        self.assertEqual(new_salt, salt)
        # Verify fresh random IVs were generated (not reusing original IVs)
        self.assertNotEqual(new_ivs[0], orig_ivs[0])

        verify_db = self.root / "enc_independent_verify.db"
        verify_db.write_bytes(plain_out)
        with sqlite3.connect(verify_db) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(db.execute("PRAGMA page_size").fetchone()[0], 4096)
            rows = {
                r[1]: r
                for r in db.execute(
                    f"SELECT local_id,server_id,real_sender_id,message_content,packed_info_data FROM {TABLE_FIRST}"
                ).fetchall()
            }
            self.assertEqual(set(rows.keys()), {101, 102, 103, 104, 105, 888})
            self.assertEqual(rows[888][3], "目标刚收到的WAL新消息")
            self.assertEqual(rows[103][4], pack_info([(1, fx["dst_first_id"]), (2, fx["dst_second_id"]), (11, 0)]))
            self.assertEqual(rows[104][4], pack_info([(1, fx["dst_second_id"]), (2, fx["dst_first_id"]), (11, 0)]))
            self.assertEqual(db.execute("SELECT k,v FROM ExtraMeta").fetchall(), [("keep_key", bytes.fromhex("DEADBEEF01020304"))])

        # Re-compare with key -> 0 missing & idempotent second run
        cmp_after = run_cli(["--compare", fx["src_root"], fx["dst_root"], "--target-keys", key_file])
        self.assertEqual(cmp_after["counts"]["missing"], 0)
        self.assertEqual(cmp_after["counts"]["present"], 5)

        hash_before = sha256_file(fx["dst_db"])
        plan2 = run_cli([
            "--build-copy", fx["src_root"], fx["dst_root"],
            "--target-keys", key_file,
            "--output", self.plans / "enc_run2",
        ])
        self.assertTrue(plan2["upToDate"])
        self.assertEqual(plan2["counts"]["inserted"], 0)
        res2 = run_cli(["--apply", plan2["planPath"], "--backup-root", self.backups])
        self.assertFalse(res2["applied"])
        self.assertTrue(res2["upToDate"])
        self.assertEqual(sha256_file(fx["dst_db"]), hash_before)

    # ------------------------------------------------------------------
    # Group 3: Conflict, Invalid IDs, Unknown packed_info_data, Triggers
    # ------------------------------------------------------------------
    def test_group3_conflicts_unknown_structures_and_triggers_blocked(self):
        fx = create_rich_pair(self.root / "conflicts", reserve_80=False, add_target_wal_msg=False)
        t0 = demo.START
        with sqlite3.connect(fx["src_db"]) as db:
            # Make 101 conflict with target (different text for same server_id=101)
            db.execute(f"UPDATE {TABLE_SECOND} SET message_content='被篡改的冲突正文' WHERE server_id=101")
            # Remove valid missing rows 104, 105; keep only 103 valid + add hazardous rows
            db.execute(f"DELETE FROM {TABLE_SECOND} WHERE server_id IN (104, 105)")
            # server_id = 0
            db.execute(
                f"INSERT INTO {TABLE_SECOND} VALUES(NULL,0,{t0+400},1,{(t0+400)*1000},1,2001,2,'零编号',NULL)"
            )
            # Duplicate server_id = 777 (2 rows)
            db.execute(
                f"INSERT INTO {TABLE_SECOND} VALUES(NULL,777,{t0+410},1,{(t0+410)*1000},1,2002,2,'重复编号A',NULL)"
            )
            db.execute(
                f"INSERT INTO {TABLE_SECOND} VALUES(NULL,777,{t0+420},1,{(t0+420)*1000},1,2003,2,'重复编号B',NULL)"
            )
            # Unknown packed_info_data tag (tag 7 = 99)
            db.execute(
                f"INSERT INTO {TABLE_SECOND} VALUES(NULL,778,{t0+430},1,{(t0+430)*1000},1,2004,2,'未知标签',?)",
                (pack_info([(1, 1), (2, 2), (7, 99)]),),
            )
            # Non-zero tag 11 in packed_info_data
            db.execute(
                f"INSERT INTO {TABLE_SECOND} VALUES(NULL,779,{t0+440},1,{(t0+440)*1000},1,2005,2,'标签11非零',?)",
                (pack_info([(1, 1), (2, 2), (11, 1)]),),
            )
            # Non-varint wire type (field 3, wire type 2 = length-delimited string "abc")
            db.execute(
                f"INSERT INTO {TABLE_SECOND} VALUES(NULL,780,{t0+450},1,{(t0+450)*1000},1,2006,2,'非变长整数',?)",
                (pack_info([(1, 1), (2, 2)]) + b"\x1a\x03abc",),
            )

        plan = run_cli(["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / "conflict_plan"])
        # Only 103 should be inserted! All hazardous records must be intercepted as review.
        self.assertEqual(plan["counts"]["inserted"], 1)
        self.assertEqual(plan["counts"]["skipped"], 1)  # 102
        self.assertEqual(plan["reviewSummary"]["conflict"], 1)  # 101
        self.assertEqual(plan["reviewSummary"]["invalidOrDuplicateId"], 3)  # 0 + two 777
        self.assertEqual(plan["reviewSummary"]["unknownPackedInfo"], 3)  # 778, 779, 780

        # Verify rebuilt copy never overwrote conflicting 101 and never inserted 0/777/778/779/780
        with sqlite3.connect(Path(plan["copyDir"]) / "message_0.db") as db:
            rows = dict(db.execute(f"SELECT server_id, message_content FROM {TABLE_FIRST}").fetchall())
            self.assertEqual(rows[101], "早上好，今天去哪？")  # Original target text preserved!
            self.assertIn(103, rows)
            for blocked_sid in (0, 777, 778, 779, 780):
                self.assertNotIn(blocked_sid, rows)

        # Target DB missing Name2Id entry or duplicate Name2Id entry MUST hard-stop!
        with sqlite3.connect(fx["dst_db"]) as db:
            db.execute("INSERT INTO Name2Id VALUES (?)", (demo.FIRST,))
        err_dup_n2i = run_cli(
            ["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / "dup_n2i_plan"],
            expect_ok=False,
        )
        self.assertEqual(err_dup_n2i.get("code"), "target_name2id_duplicate")

        # Target DB containing a trigger MUST hard-stop immediately!
        with sqlite3.connect(fx["dst_db"]) as db:
            db.execute("DELETE FROM Name2Id WHERE rowid = (SELECT MAX(rowid) FROM Name2Id WHERE user_name=?)", (demo.FIRST,))
            db.execute(f"CREATE TRIGGER trig_guard AFTER INSERT ON {TABLE_FIRST} BEGIN SELECT 1; END")
        err = run_cli(
            ["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / "trigger_plan"],
            expect_ok=False,
        )
        self.assertEqual(err.get("code"), "target_has_trigger")
        self.assertFalse((self.plans / "trigger_plan/message_0.db").exists())

    # ------------------------------------------------------------------
    # Group 4: WeChat Running & Anti-Drift & Demo/Symlink Guards
    # ------------------------------------------------------------------
    def test_group4_wechat_running_drift_and_path_guards(self):
        fx = create_rich_pair(self.root / "gates", reserve_80=False, add_target_wal_msg=True)
        plan = run_cli(["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / "gates_plan"])
        orig_main_hash = sha256_file(fx["dst_db"])

        # Gate 1: WeChat running rejects apply
        err_wc = run_cli(
            ["--apply", plan["planPath"], "--backup-root", self.backups],
            expect_ok=False,
            env_extra={"WECHAT_RECOVERY_TEST_WECHAT_RUNNING": "1"},
        )
        self.assertEqual(err_wc.get("code"), "wechat_running")
        self.assertEqual(sha256_file(fx["dst_db"]), orig_main_hash)

        # Gate 2A: 1-byte change in target -wal rejects apply
        wal_path = Path(str(fx["dst_db"]) + "-wal")
        orig_wal = wal_path.read_bytes()
        mutated_wal = bytearray(orig_wal)
        mutated_wal[-1] ^= 0x01
        wal_path.write_bytes(mutated_wal)
        err_wal = run_cli(["--apply", plan["planPath"], "--backup-root", self.backups], expect_ok=False)
        self.assertEqual(err_wal.get("code"), "target_drifted")

        # Restore WAL bytes, but keep changed nanosecond mtime -> STILL rejects apply!
        wal_path.write_bytes(orig_wal)
        st = wal_path.stat()
        os.utime(wal_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1000))
        err_mtime = run_cli(["--apply", plan["planPath"], "--backup-root", self.backups], expect_ok=False)
        self.assertEqual(err_mtime.get("code"), "target_drifted")

        # Gate 2B: Re-build plan, then flip 1 byte in main DB -> rejects apply!
        plan2 = run_cli(["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / "gates_plan2"])
        raw_main = bytearray(fx["dst_db"].read_bytes())
        raw_main[-1] ^= 0x01
        fx["dst_db"].write_bytes(raw_main)
        err_main = run_cli(["--apply", plan2["planPath"], "--backup-root", self.backups], expect_ok=False)
        self.assertEqual(err_main.get("code"), "target_drifted")

        # Gate 4: Forbid apply to the walkthrough sample, even if the plan flag is edited.
        demo_dir = self.root / "demo"
        subprocess.run([sys.executable, "-B", str(Path(demo.__file__)), str(demo_dir)], check=True)
        demo_accounts = sorted(demo_dir.iterdir())
        sample_report = run_cli(["--compare", *demo_accounts])
        self.assertEqual(sample_report["counts"]["missing"], 5)
        self.assertTrue(sample_report["sample"])
        demo_plan = run_cli(["--build-copy", demo_accounts[0], demo_accounts[1], "--output", self.plans / "demo_plan"])
        self.assertTrue(demo_plan["sample"])
        err_demo = run_cli(["--apply", demo_plan["planPath"], "--backup-root", self.backups], expect_ok=False)
        self.assertEqual(err_demo.get("code"), "demo_target_forbidden")
        sample_plan_file = Path(demo_plan["planPath"])
        demo_plan["sample"] = False
        sample_plan_file.write_text(json.dumps(demo_plan))
        edited_demo = run_cli(["--apply", sample_plan_file, "--backup-root", self.backups], expect_ok=False)
        self.assertEqual(edited_demo.get("code"), "demo_target_forbidden")

        # Gate 4: Symlink path rejected
        real_copy = self.root / "symlink_test_plan"
        shutil.copytree(self.plans / "gates_plan2", real_copy)
        symlink_plan = self.root / "plan_link.json"
        os.symlink(real_copy / "plan.json", symlink_plan)
        err_sym = run_cli(["--apply", symlink_plan, "--backup-root", self.backups], expect_ok=False)
        self.assertEqual(err_sym.get("code"), "symlink_rejected")

    # ------------------------------------------------------------------
    # Group 5: Cross-Restart One-Click Rollback + Post-Change Warning & Snapshot
    # ------------------------------------------------------------------
    def test_group5_rollback_normal_and_after_post_apply_change(self):
        # 5A: Normal rollback byte-for-byte restores main DB + original -wal + original -shm
        fx = create_rich_pair(self.root / "rb_normal", reserve_80=False, add_target_wal_msg=True)
        wal_path = Path(str(fx["dst_db"]) + "-wal")
        shm_path = Path(str(fx["dst_db"]) + "-shm")
        orig_main = fx["dst_db"].read_bytes()
        orig_wal = wal_path.read_bytes()
        orig_shm = shm_path.read_bytes() if shm_path.exists() else None

        plan = run_cli(["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / "rb_plan1"])
        applied = run_cli(["--apply", plan["planPath"], "--backup-root", self.backups])
        backup_id = applied["backupId"]
        self.assertFalse(wal_path.exists())

        # Cross-restart listing
        listing = run_cli(["--list-backups", "--backup-root", self.backups])
        item = next(b for b in listing["backups"] if b["backupId"] == backup_id)
        self.assertEqual(item["status"], "applied")
        self.assertTrue(item["canRollback"])
        self.assertFalse(item["changedSinceApply"])

        # Gate 1: WeChat running blocks rollback too
        err_wc = run_cli(
            ["--rollback", backup_id, "--backup-root", self.backups],
            expect_ok=False,
            env_extra={"WECHAT_RECOVERY_TEST_WECHAT_RUNNING": "1"},
        )
        self.assertEqual(err_wc.get("code"), "wechat_running")

        # Execute normal rollback
        rb = run_cli(["--rollback", backup_id, "--backup-root", self.backups])
        self.assertTrue(rb["rolledBack"])
        self.assertFalse(rb["changedBeforeRollback"])
        self.assertIsNone(rb.get("emergencySnapshotDir"))
        self.assertEqual(fx["dst_db"].read_bytes(), orig_main)
        self.assertEqual(wal_path.read_bytes(), orig_wal)
        if orig_shm is not None:
            self.assertEqual(shm_path.read_bytes(), orig_shm)

        manifest = json.loads(Path(applied["manifestPath"]).read_text())
        self.assertEqual(manifest["status"], "rolled_back")

        # 5B: Post-apply change warning + emergency snapshot on --force-after-change
        plan2 = run_cli(["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / "rb_plan2"])
        applied2 = run_cli(["--apply", plan2["planPath"], "--backup-root", self.backups])
        backup_id2 = applied2["backupId"]

        # Simulate WeChat opening and writing a new message after apply!
        with sqlite3.connect(fx["dst_db"]) as db:
            db.execute(
                f"INSERT INTO {TABLE_FIRST}(local_id,server_id,create_time,local_type,sort_seq,"
                "real_sender_id,server_seq,status,message_content,packed_info_data) "
                "VALUES(NULL,9999,?,1,?,?,9999,2,'写回后又新收到的消息',NULL)",
                (demo.START + 1200, (demo.START + 1200) * 1000, fx["dst_second_id"]),
            )
            db.commit()
        changed_main_bytes = fx["dst_db"].read_bytes()

        listing2 = run_cli(["--list-backups", "--backup-root", self.backups])
        item2 = next(b for b in listing2["backups"] if b["backupId"] == backup_id2)
        self.assertTrue(item2["changedSinceApply"])

        # Without --force-after-change: must warn & refuse!
        warn = run_cli(["--rollback", backup_id2, "--backup-root", self.backups], expect_ok=False)
        self.assertEqual(warn.get("code"), "target_changed_after_apply")
        self.assertTrue(warn.get("requiresForceConfirmation"))
        # Target still has the post-apply new message untouched
        self.assertEqual(fx["dst_db"].read_bytes(), changed_main_bytes)

        # With --force-after-change: saves emergency snapshot FIRST, then restores original byte-for-byte!
        forced = run_cli(["--rollback", backup_id2, "--backup-root", self.backups, "--force-after-change"])
        self.assertTrue(forced["rolledBack"])
        self.assertTrue(forced["changedBeforeRollback"])
        snap_dir = Path(forced["emergencySnapshotDir"])
        self.assertTrue(snap_dir.is_dir())
        self.assertEqual(snap_dir.stat().st_mode & 0o077, 0)
        self.assertEqual((snap_dir / "files/message_0.db").read_bytes(), changed_main_bytes)
        self.assertTrue((snap_dir / "emergency-manifest.json").is_file())

        # Original pre-apply files fully restored
        self.assertEqual(fx["dst_db"].read_bytes(), orig_main)
        self.assertEqual(wal_path.read_bytes(), orig_wal)
        if orig_shm is not None:
            self.assertEqual(shm_path.read_bytes(), orig_shm)

    # ------------------------------------------------------------------
    # Group 6: Mid-Apply Failure Automatic Rollback (No Partial DB / Orphan WAL / Temp)
    # ------------------------------------------------------------------
    def test_group6_mid_apply_failure_auto_rollback(self):
        for step in ("after_staging", "after_replace", "after_sidecar_cleanup", "after_verify",
                     "save_applied_manifest"):
            with self.subTest(fail_step=step):
                fx = create_rich_pair(self.root / f"fail_{step}", reserve_80=False, add_target_wal_msg=True)
                wal_path = Path(str(fx["dst_db"]) + "-wal")
                shm_path = Path(str(fx["dst_db"]) + "-shm")
                orig_main = fx["dst_db"].read_bytes()
                orig_wal = wal_path.read_bytes()
                orig_shm = shm_path.read_bytes() if shm_path.exists() else None
                msg_dir = fx["dst_db"].parent
                orig_names = sorted(p.name for p in msg_dir.iterdir())

                plan = run_cli(["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / f"fail_{step}"])
                err = run_cli(
                    ["--apply", plan["planPath"], "--backup-root", self.backups],
                    expect_ok=False,
                    env_extra={"WECHAT_RECOVERY_TEST_FAIL_STEP": step},
                )
                self.assertEqual(err.get("code"), "apply_failed_rolled_back")
                self.assertTrue(err.get("autoRolledBack"))

                # Exact original files restored; zero staging temp files or orphan sidecars left!
                self.assertEqual(sorted(p.name for p in msg_dir.iterdir()), orig_names)
                self.assertEqual(fx["dst_db"].read_bytes(), orig_main)
                self.assertEqual(wal_path.read_bytes(), orig_wal)
                if orig_shm is not None:
                    self.assertEqual(shm_path.read_bytes(), orig_shm)

                # Manifest reflects auto rollback
                b_id = err["backupId"]
                manifest = json.loads((self.backups / b_id / "manifest.json").read_text())
                self.assertEqual(manifest["status"], "rolled_back")
                self.assertTrue(manifest["rollback"]["autoRolledBack"])

    def test_repeated_and_interrupted_rollback_protect_current_messages(self):
        for status in ("rolled_back", "applying", "rolling_back"):
            with self.subTest(status=status):
                fx = create_rich_pair(self.root / status, add_target_wal_msg=False)
                plan = run_cli(["--build-copy", fx["src_root"], fx["dst_root"],
                                "--output", self.plans / status])
                applied = run_cli(["--apply", plan["planPath"], "--backup-root", self.backups])
                args = ["--rollback", applied["backupId"], "--backup-root", self.backups]
                ledger = Path(applied["manifestPath"])
                if status == "rolled_back":
                    run_cli(args)
                else:
                    data = json.loads(ledger.read_text())
                    data["status"] = status
                    for shard in data["affectedShards"]:
                        shard.pop("appliedSha256", None)
                    ledger.write_text(json.dumps(data))
                db = sqlite3.connect(fx["dst_db"])
                try:
                    db.execute(f"INSERT INTO {TABLE_FIRST}(server_id, local_type, message_content) VALUES(?, 1, ?)",
                               (9998, "后来收到的虚构消息"))
                    db.commit()
                finally:
                    db.close()
                changed = fx["dst_db"].read_bytes()
                listing = run_cli(["--list-backups", "--backup-root", self.backups])
                item = next(item for item in listing["backups"] if item["backupId"] == applied["backupId"])

                if status == "rolled_back":
                    self.assertFalse(item["canRollback"])
                    for flags in ([], ["--force-after-change"]):
                        err = run_cli([*args, *flags], expect_ok=False)
                        self.assertEqual(err["code"], "backup_already_rolled_back")
                    self.assertFalse(list(Path(applied["backupDir"]).glob("emergency-snapshot-*")))
                    self.assertEqual(fx["dst_db"].read_bytes(), changed)
                    continue

                self.assertTrue(item["changedSinceApply"])
                err = run_cli(args, expect_ok=False)
                self.assertEqual(err["code"], "target_changed_after_apply")
                self.assertEqual(fx["dst_db"].read_bytes(), changed)
                lock = os.open(fx["dst_db"].parent, os.O_RDONLY)
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    err = run_cli([*args, "--force-after-change"], expect_ok=False)
                    self.assertEqual(err["code"], "target_busy")
                finally:
                    os.close(lock)
                forced = run_cli([*args, "--force-after-change"])
                saved = Path(forced["emergencySnapshotDir"]) / "files/message_0.db"
                self.assertEqual(saved.read_bytes(), changed)
                self.assertEqual(json.loads(ledger.read_text())["status"], "rolled_back")

    def test_key_buffers_wiped_explicitly_and_at_scope_end(self):
        key_file = self.root / "fictional-key.json"
        key_file.write_text(json.dumps({"keys": {"message_0.db": {"enc_key": bytes(range(32)).hex()}}}))
        result = run_cli(["--test-key-lifecycle", key_file, self.root / "message_0.db"],
                         use_test_build=True)
        self.assertTrue(result["cleared"])

    def test_same_directory_alias_rejected_and_independent_copy_allowed(self):
        fx = create_rich_pair(self.root / "directory-identity", add_target_wal_msg=False)
        original = fx["src_root"]
        alias = self.root / "source-alias"
        alias.symlink_to(original, target_is_directory=True)
        canonical = original.resolve()
        paths = [alias, original / "db_storage/message", canonical]
        if canonical.is_relative_to("/private/var"):
            paths.append(Path("/var") / canonical.relative_to("/private/var"))
        for other in paths:
            with self.subTest(other=other):
                error = run_cli(["--compare", original, other], expect_ok=False)
                self.assertIn("同一份资料", error["error"])
        independent = self.root / "independent-target"
        shutil.copytree(fx["dst_root"], independent)
        run_cli(["--compare", original, independent])

    def test_release_binary_has_only_system_dependencies_and_no_test_switches(self):
        arches = audit_binary(BINARY)
        self.assertIn(platform.machine(), arches)

    def test_release_enforces_process_check_even_with_test_environment(self):
        fx = create_rich_pair(self.root / "release-gate", add_target_wal_msg=False)
        plan = run_cli(["--build-copy", fx["src_root"], fx["dst_root"], "--output", self.plans / "release-gate"])
        original = fx["dst_db"].read_bytes()
        helper_source = self.root / "fixture.c"
        helper_source.write_text('#include <stdio.h>\nint main(void) { puts("ready"); fflush(stdout); return getchar() == EOF; }\n')
        renamed_app = self.root / "Fictional.app/Contents"
        renamed_helper = renamed_app / "MacOS/RenamedFixture"
        renamed_helper.parent.mkdir(parents=True)
        (renamed_app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.tencent.xinWeChat"}))
        for helper in (self.root / "WeChatHelper", renamed_helper):
            with self.subTest(helper=helper):
                subprocess.run(["xcrun", "clang", str(helper_source), "-o", str(helper)], check=True, capture_output=True)
                child = subprocess.Popen([str(helper)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                try:
                    self.assertEqual(child.stdout.readline(), b"ready\n")
                    err = run_cli(["--apply", plan["planPath"], "--backup-root", self.backups],
                                  expect_ok=False, use_test_build=False,
                                  env_extra={"WECHAT_RECOVERY_TEST_WECHAT_RUNNING": "0"})
                    self.assertEqual(err["code"], "wechat_running")
                finally:
                    child.terminate()
                    child.communicate(timeout=10)
        self.assertEqual(fx["dst_db"].read_bytes(), original)
        self.assertFalse(list(self.backups.iterdir()) if self.backups.exists() else [])

    # ------------------------------------------------------------------
    # Group 7: File permission, sorting, key rules, encryption and pairing
    # ------------------------------------------------------------------
    def test_group7_edge_cases(self):
        # (1) Permission denied clear guidance + skipping single unreadable sibling dir
        perm_parent = self.root / "perm_scan"
        blocked_dir = perm_parent / "aaa_blocked"
        blocked_dir.mkdir(parents=True)
        (blocked_dir / "db_storage/message").mkdir(parents=True)
        demo.make_account(perm_parent, demo.FIRST, demo.SECOND, False)
        os.chmod(blocked_dir, 0o000)
        self.addCleanup(lambda: os.chmod(blocked_dir, 0o700) if blocked_dir.exists() else None)

        # Direct read on blocked dir -> clear Chinese permission guidance
        err_perm = run_cli(["--list-chats", blocked_dir], expect_ok=False)
        self.assertEqual(err_perm.get("code"), "permission_denied")
        self.assertIn("当前用户有权访问", err_perm["error"])

        # Scanning parent skips unreadable sibling and still discovers valid account!
        listed = run_cli(["--list-chats", perm_parent])
        self.assertEqual(listed["owner"], demo.FIRST)

        # (2) Numeric shard sorting (>10 shards: message_10.db must come AFTER message_2.db)
        fx_num = create_rich_pair(self.root / "numeric_shards", reserve_80=False, add_target_wal_msg=False)
        msg_dir = fx_num["dst_db"].parent
        # Copy message_0.db into message_2.db and message_10.db (empty chat rows in 2 and 10)
        for num in (2, 10):
            dst_n = msg_dir / f"message_{num}.db"
            shutil.copyfile(fx_num["dst_db"], dst_n)
            with sqlite3.connect(dst_n) as db:
                db.execute(f"DELETE FROM {TABLE_FIRST}")
        plan_num = run_cli([
            "--build-copy", fx_num["src_root"], fx_num["dst_root"],
            "--output", self.plans / "numeric_plan",
        ])
        # Must pick message_10.db (numerically highest), NOT message_2.db (lexicographically highest)!
        self.assertEqual(plan_num["affectedShard"], "message_10.db")

        # (3) Key JSON multi-suffix conflict reports explicit conflict error
        fx_key = create_rich_pair(self.root / "key_conflict", reserve_80=True, add_target_wal_msg=False)
        key = bytes(range(32))
        salt = bytes(range(16))
        fx_key["dst_db"].write_bytes(encrypt_db_bytes(fx_key["dst_db"].read_bytes(), key, salt))
        conflict_keys = self.root / "conflict_keys.json"
        conflict_keys.write_text(json.dumps({
            "keys": {
                "message_0.db": {"enc_key": key.hex()},
                "message/message_0.db": {"enc_key": key.hex()},
            }
        }))
        err_key = run_cli(["--list-chats", fx_key["dst_root"], "--keys", conflict_keys], expect_ok=False)
        self.assertEqual(err_key.get("code"), "key_rule_conflict")
        self.assertIn("密钥规则存在冲突", err_key["error"])

        # (4) Legacy WeChat 3.x encrypted DB (non-4096 page / non-80 reserve / SQLCipher 3 SHA1)
        legacy_root = self.root / "legacy3"
        demo.make_account(legacy_root, demo.FIRST, demo.SECOND, False)
        legacy_acct = next(legacy_root.iterdir())
        legacy_db = legacy_acct / "db_storage/message/message_0.db"
        legacy_key = bytes(range(1, 33))
        legacy_keys_file = self.root / "legacy_keys.json"
        legacy_keys_file.write_text(json.dumps({"keys": {"message_0.db": {"enc_key": legacy_key.hex()}}}))

        # Case 4A: 1024-byte page size (3072 bytes total, non-4096 multiple)
        legacy_db.write_bytes(os.urandom(3072))
        err_l1 = run_cli(["--list-chats", legacy_acct, "--keys", legacy_keys_file], expect_ok=False)
        self.assertEqual(err_l1.get("code"), "unsupported_legacy_encrypted_db")
        self.assertIn("3.x", err_l1["error"])

        # Case 4B: 4096-byte total length, authenticated SQLCipher 3 (1024B page, 48B reserve, HMAC-SHA1)
        s3_salt = bytes(range(16, 32))
        s3_mac_key = hashlib.pbkdf2_hmac("sha1", legacy_key, bytes(v ^ 0x3A for v in s3_salt), 2, 32)
        body_and_iv = os.urandom(1024 - 16 - 32)
        s3_tag = hmac.digest(s3_mac_key, body_and_iv + struct.pack("<I", 1), "sha1")
        page1_s3 = s3_salt + body_and_iv + s3_tag + bytes(12)
        legacy_db.write_bytes(page1_s3 + os.urandom(3072))
        err_l2 = run_cli(["--list-chats", legacy_acct, "--keys", legacy_keys_file], expect_ok=False)
        self.assertEqual(err_l2.get("code"), "unsupported_legacy_encrypted_db")
        self.assertIn("3.x", err_l2["error"])

        # Case 4C: 4096-byte SQLCipher 4 authenticated page, but decrypted SQLite header has reserve=48 (not 80)
        fake_plain = bytearray(4096)
        fake_plain[:16] = SQLITE_HEADER
        fake_plain[16:18] = b"\x10\x00"
        fake_plain[20] = 48  # Not 80!
        s4_auth = hashlib.pbkdf2_hmac("sha512", legacy_key, bytes(v ^ 0x3A for v in s3_salt), 2, 32)
        legacy_db.write_bytes(encrypt_page_sqlcipher4(bytes(fake_plain), 1, legacy_key, s4_auth, s3_salt, bytes(16)))
        err_l3 = run_cli(["--list-chats", legacy_acct, "--keys", legacy_keys_file], expect_ok=False)
        self.assertEqual(err_l3.get("code"), "unsupported_legacy_encrypted_db")
        self.assertIn("80", err_l3["error"])

        # Contrast: genuinely truncated 4095-byte file -> normal decrypt_failed (NOT misclassified as 3.x)
        legacy_db.write_bytes(os.urandom(4095))
        err_trunc = run_cli(["--list-chats", legacy_acct, "--keys", legacy_keys_file], expect_ok=False)
        self.assertEqual(err_trunc.get("code"), "decrypt_failed")

        # (5) Manual pairing with non-text-only messages when owner cannot be auto-detected
        nt_root = self.root / "non_text_manual"
        demo.make_account(nt_root, demo.FIRST, demo.SECOND, False)
        demo.make_account(nt_root, demo.SECOND, demo.FIRST, True)
        nt_a, nt_b = sorted(nt_root.iterdir())
        with sqlite3.connect(nt_a / "db_storage/message/message_0.db") as db:
            # Introduce ambiguity in owner detection AND delete all text rows in target conversation
            db.execute(f"INSERT INTO {TABLE_FRIEND} VALUES(NULL,999,1742220000,1,2,'制造归属歧义')")
            db.execute(f"DELETE FROM {TABLE_SECOND} WHERE local_type=1")
        err_nt = run_cli(
            ["--compare", nt_a, nt_b, "--peer", demo.SECOND, "--target-peer", demo.FIRST],
            expect_ok=False,
        )
        self.assertEqual(err_nt.get("code"), "manual_pair_non_text_only")
        self.assertIn("非文字", err_nt["error"])


if __name__ == "__main__":
    unittest.main()
