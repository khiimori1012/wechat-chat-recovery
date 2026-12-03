#!/usr/bin/env python3
"""把已关闭的普通 SQLite 离线副本重加密为一个新的 SQLCipher 4 文件。

原始数据库、参考库和密钥文件只读。仅支持 4096 字节页面及 80 字节预留区。
保留参考库盐值，逐页使用新随机 IV；不处理 WAL，不连接或操作微信。
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import sqlite3
import struct
import tempfile

if __package__:
    from .checked_paths import checked_path as _checked_path
else:
    from checked_paths import checked_path as _checked_path

try:
    from Crypto.Cipher import AES
except ModuleNotFoundError as exc:
    raise SystemExit(
        "缺少加密依赖 pycryptodome（模块 Crypto.Cipher）。\n"
        "请先安装：pip3 install -r tools/offline/requirements.txt\n"
        "注意：请安装 pycryptodome，不要安装已停更的旧包 pycrypto。"
    ) from exc

PAGE_SIZE = 4096
RESERVE_SIZE = 80
SQLITE_HEADER = b"SQLite format 3\0"


class ValidationError(Exception):
    """Only fixed error codes may be passed to this exception."""


def checked_path(value, existing=True):
    return _checked_path(value, existing, error=ValidationError)


def stamp(path):
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_key(path, reference):
    if path.stat().st_mode & 0o077 or path.stat().st_size > 65536:
        raise ValidationError("key_manifest_permissions_or_size_invalid")
    raw = bytearray(65537)
    try:
        with path.open("rb", buffering=0) as stream:
            count = stream.readinto(raw)
        if count > 65536:
            raise ValidationError("key_manifest_permissions_or_size_invalid")
        del raw[count:]
        manifest = json.loads(raw)
    except (ValueError, UnicodeError):
        raise ValidationError("invalid_key_manifest") from None
    finally:
        raw[:] = bytes(len(raw))
    if not isinstance(manifest, dict) or set(manifest) != {"keys"}:
        raise ValidationError("invalid_key_manifest_shape")
    keys = manifest["keys"]
    if not isinstance(keys, dict) or len(keys) != 1:
        raise ValidationError("exactly_one_key_entry_required")
    name, entry = next(iter(keys.items()))
    if not isinstance(name, str) or not isinstance(entry, dict):
        raise ValidationError("invalid_key_entry")
    relative = PurePosixPath(name)
    if relative.is_absolute() or ".." in relative.parts or not relative.parts:
        raise ValidationError("key_reference_path_invalid")
    if not reference.as_posix().endswith("/" + relative.as_posix()):
        raise ValidationError("key_entry_does_not_match_reference")
    value = entry.get("enc_key")
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValidationError("invalid_raw_key")
    return bytearray.fromhex(value)


def validate_header(page, page_count=None):
    if len(page) != PAGE_SIZE or page[:16] != SQLITE_HEADER:
        raise ValidationError("invalid_plaintext_header")
    if page[16:18] != b"\x10\x00" or page[20] != RESERVE_SIZE:
        raise ValidationError("unsupported_page_size_or_reserve")
    if page[18] not in (1, 2) or page[19] != page[18] or page[21:24] != bytes((64, 32, 32)):
        raise ValidationError("unsupported_sqlite_header_layout")
    if int.from_bytes(page[44:48], "big") not in (1, 2, 3, 4):
        raise ValidationError("unsupported_sqlite_schema_format")
    if int.from_bytes(page[56:60], "big") not in (1, 2, 3):
        raise ValidationError("unsupported_sqlite_text_encoding")
    if page_count is not None:
        if int.from_bytes(page[28:32], "big") != page_count or page[24:28] != page[92:96]:
            raise ValidationError("plaintext_main_header_not_current")


def check_sqlite(path):
    connection = None
    try:
        connection = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA temp_store=MEMORY")
        if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValidationError("plaintext_integrity_check_failed")
    except sqlite3.Error:
        raise ValidationError("plaintext_sqlite_read_failed") from None
    finally:
        if connection is not None:
            connection.close()


def encrypt_one(db_path, reference_path, keys_path, out_path, report_path):
    os.umask(0o077)
    db, reference, keys = [checked_path(value) for value in (db_path, reference_path, keys_path)]
    out, report = [checked_path(value, existing=False) for value in (out_path, report_path)]
    inputs = (db, reference, keys)
    if len(set(inputs)) != 3 or any(os.path.samefile(a, b) for i, a in enumerate(inputs) for b in inputs[i + 1:]):
        raise ValidationError("inputs_must_be_distinct_files")
    if out == report or out in inputs or report in inputs or out.exists() or report.exists():
        raise ValidationError("outputs_must_be_distinct_and_new")
    before = {path: stamp(path) for path in inputs}
    size, reference_size = db.stat().st_size, reference.stat().st_size
    if any(value < PAGE_SIZE or value % PAGE_SIZE for value in (size, reference_size)):
        raise ValidationError("complete_4096_byte_pages_required")
    pages = size // PAGE_SIZE
    if pages > 0xFFFFFFFE:
        raise ValidationError("database_page_count_out_of_range")
    for suffix in ("-wal", "-journal"):
        sidecar = Path(str(db) + suffix)
        if sidecar.is_symlink() or (sidecar.exists() and sidecar.stat().st_size):
            raise ValidationError("plaintext_has_unmerged_sidecar")
    with db.open("rb") as stream:
        plain_first = stream.read(PAGE_SIZE)
    validate_header(plain_first, pages)
    with reference.open("rb") as stream:
        reference_first = stream.read(PAGE_SIZE)
    if len(reference_first) != PAGE_SIZE or reference_first.startswith(SQLITE_HEADER):
        raise ValidationError("encrypted_reference_required")
    salt = reference_first[:16]
    temporary = report_temporary = None
    published = []
    key = mac_key = None
    try:
        key = load_key(keys, reference)
        mac_key = bytearray(hashlib.pbkdf2_hmac(
            "sha512", key, bytes(value ^ 0x3A for value in salt), 2, 32))
        tag = hmac.new(mac_key, reference_first[16:4032] + struct.pack("<I", 1), hashlib.sha512).digest()
        if not hmac.compare_digest(tag, reference_first[4032:]):
            raise ValidationError("reference_key_authentication_failed")
        decoded_reference = SQLITE_HEADER + AES.new(
            key, AES.MODE_CBC, reference_first[4016:4032]).decrypt(reference_first[16:4016]) + bytes(80)
        validate_header(decoded_reference)
        # Header counters/page counts may change; storage format and identity markers do not.
        if any(plain_first[start:end] != decoded_reference[start:end]
               for start, end in ((16, 18), (20, 24), (56, 60), (68, 72))):
            raise ValidationError("plaintext_storage_profile_differs_from_reference")
        check_sqlite(db)
        for path in (out, report):
            path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            if path.parent.stat().st_mode & 0o077:
                raise ValidationError("existing_output_directory_not_private")
        fd, filename = tempfile.mkstemp(prefix=".single-encrypted-db-", dir=out.parent)
        temporary = Path(filename)
        os.fchmod(fd, 0o600)
        plaintext_hash, encrypted_hash = hashlib.sha256(), hashlib.sha256()
        with os.fdopen(fd, "wb") as writer, db.open("rb") as reader:
            for number in range(1, pages + 1):
                page = reader.read(PAGE_SIZE)
                if len(page) != PAGE_SIZE:
                    raise ValidationError("plaintext_changed_or_truncated")
                plaintext_hash.update(page)
                start = 16 if number == 1 else 0
                iv = os.urandom(16)
                ciphertext = AES.new(key, AES.MODE_CBC, iv).encrypt(page[start:4016])
                tag = hmac.new(mac_key, ciphertext + iv + struct.pack("<I", number), hashlib.sha512).digest()
                encoded = (salt if number == 1 else b"") + ciphertext + iv + tag
                if len(encoded) != PAGE_SIZE:
                    raise ValidationError("internal_page_length_error")
                writer.write(encoded)
                encrypted_hash.update(encoded)
            if reader.read(1):
                raise ValidationError("plaintext_changed_or_extended")
            writer.flush()
            os.fsync(writer.fileno())
        if any(stamp(path) != before[path] for path in inputs) or file_digest(db) != plaintext_hash.hexdigest():
            raise ValidationError("input_changed_during_encryption")
        metadata = {
            "encrypted": True, "database_count": 1, "page_size": PAGE_SIZE,
            "reserved_bytes_per_page": RESERVE_SIZE, "encrypted_pages": pages,
            "reference_pages": reference_size // PAGE_SIZE, "reference_first_page_authenticated": True,
            "original_salt_preserved": True, "random_iv_per_page": True,
            "plaintext_integrity_check": "ok", "plaintext_open_mode": "read_only_immutable",
            "plaintext_sha256": plaintext_hash.hexdigest(), "encrypted_sha256": encrypted_hash.hexdigest(),
            "wal_applied": False, "independent_decryption_verified": False,
            "scope": "new_offline_file_only",
        }
        fd, filename = tempfile.mkstemp(prefix=".encryption-report-", dir=report.parent)
        report_temporary = Path(filename)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as writer:
            json.dump(metadata, writer, indent=2)
            writer.write("\n")
            writer.flush()
            os.fsync(writer.fileno())
        os.link(temporary, out)
        published.append(out)
        os.link(report_temporary, report)
        published.append(report)
        return metadata
    except BaseException:
        for path in published:
            path.unlink(missing_ok=True)
        raise
    finally:
        for secret in (key, mac_key):
            if secret is not None:
                secret[:] = bytes(len(secret))
        for path in (temporary, report_temporary):
            if path is not None:
                path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("db", "reference-db", "keys", "out", "report"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    previous = {}

    def interrupted(_signum, _frame):
        raise ValidationError("interrupted")

    try:
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[signum] = signal.signal(signum, interrupted)
        result = encrypt_one(args.db, args.reference_db, args.keys, args.out, args.report)
        print(json.dumps({key: result[key] for key in (
            "encrypted", "encrypted_pages", "original_salt_preserved", "plaintext_integrity_check",
            "independent_decryption_verified", "wal_applied")}))
        return 0
    except ValidationError as error:
        print(json.dumps({"encrypted": False, "error_code": str(error)}))
        return 2
    except Exception:
        print(json.dumps({"encrypted": False, "error_code": "unexpected_local_error"}))
        return 2
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


if __name__ == "__main__":
    raise SystemExit(main())
