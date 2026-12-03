#!/usr/bin/env python3
"""Validate and decrypt exactly one copied SQLCipher 4 main database.

No WAL replay, WeChat access, network access, or message/contact queries.
Only a completely authenticated, SQLite-checked copy is published.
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
import stat
import struct
import tempfile

if __package__:
    from .checked_paths import checked_path
else:
    from checked_paths import checked_path

try:
    from Crypto.Cipher import AES
except ModuleNotFoundError as exc:
    raise SystemExit(
        "缺少加密依赖 pycryptodome（模块 Crypto.Cipher）。\n"
        "请先安装：pip3 install -r tools/offline/requirements.txt\n"
        "注意：请安装 pycryptodome，不要安装已停更的旧包 pycrypto。"
    ) from exc

PAGE_SIZE = 4096
RESERVE = 80
SQLITE_HEADER = b"SQLite format 3\0"
UNMERGED_WAL = "database_has_unmerged_wal"
KNOWN_COLUMNS = frozenset({
    "local_id", "server_id", "local_type", "sort_seq", "real_sender_id",
    "create_time", "status", "upload_status", "download_status",
    "origin_source", "source", "message_content", "compress_content",
    "packed_info", "WCDB_CT_message_content", "user_name", "id",
    "username", "nickname", "is_session", "is_chat_room", "type",
})


class ValidationError(Exception):
    """Contains only a fixed, non-sensitive error code."""


def private_parent(path):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.parent.stat().st_mode & 0o077:
        raise ValidationError("existing_output_directory_not_private")


def require_no_unmerged_wal(db):
    wal = db.with_name(db.name + "-wal")
    try:
        info = wal.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode) or info.st_size:
        raise ValidationError(UNMERGED_WAL)


def load_single_key(keys_path, db_path):
    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValidationError("invalid_key_manifest")
        return fields

    raw = bytearray(65537)
    try:
        fd = os.open(keys_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb", buffering=0) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValidationError("key_file_not_regular")
            if info.st_mode & 0o077:
                raise ValidationError("key_file_permissions_not_private")
            if info.st_size > 65536:
                raise ValidationError("key_manifest_too_large")
            count = stream.readinto(raw)
        if count > 65536:
            raise ValidationError("key_manifest_too_large")
        del raw[count:]
        manifest = json.loads(raw, object_pairs_hook=unique_fields)
    except OSError:
        raise ValidationError("key_file_not_regular") from None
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
        raise ValidationError("key_entry_path_not_relative")
    if not db_path.as_posix().endswith("/" + relative.as_posix()):
        raise ValidationError("key_entry_does_not_match_database")
    key_hex = entry.get("enc_key")
    if not isinstance(key_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", key_hex):
        raise ValidationError("invalid_raw_key_length")
    return bytearray.fromhex(key_hex)


def page_mac_key(key, first_page):
    return bytearray(hashlib.pbkdf2_hmac(
        "sha512", key, bytes(value ^ 0x3A for value in first_page[:16]), 2, 32))


def page_authenticated(page, number, mac_key):
    start = 16 if number == 1 else 0
    expected = hmac.new(mac_key, page[start:4032] + struct.pack("<I", number), hashlib.sha512).digest()
    return hmac.compare_digest(expected, page[4032:PAGE_SIZE])


def sqlite_report(path):
    connection = None
    try:
        connection = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA temp_store=MEMORY")
        check = connection.execute("PRAGMA integrity_check").fetchall()
        if check != [("ok",)]:
            raise ValidationError("sqlite_integrity_check_failed")
        names = [row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        )]
        message_names = [name for name in names if re.fullmatch(r"Msg_[0-9a-fA-F]{32}", name)]
        representatives = []
        selected = []
        if message_names:
            selected.append(("message", message_names[0]))
        if "Name2Id" in names:
            selected.append(("sender_id_mapping", "Name2Id"))
        for kind, name in selected:
            columns = []
            for _, column, declared_type, not_null, _, primary_key in connection.execute(
                "SELECT * FROM pragma_table_info(?)", (name,)
            ):
                safe_type = declared_type.upper()
                if safe_type not in {"INTEGER", "INT", "BIGINT", "TEXT", "BLOB", "REAL", "NUMERIC", ""}:
                    safe_type = "OTHER"
                columns.append({
                    "name": column if column in KNOWN_COLUMNS else "other_column",
                    "declared_type": safe_type,
                    "not_null": bool(not_null),
                    "primary_key_position": primary_key,
                })
            representatives.append({"kind": kind, "column_count": len(columns), "columns": columns})
        return {
            "integrity_check": "ok", "table_count": len(names),
            "message_table_count": len(message_names),
            "representative_structures": representatives,
            "sqlite_open_mode": "read_only_immutable",
        }
    except sqlite3.Error:
        raise ValidationError("sqlite_validation_failed") from None
    finally:
        if connection is not None:
            connection.close()


def decrypt_one(db_path, keys_path, out_path, report_path):
    os.umask(0o077)
    db, keys, out, report = (
        checked_path(value, existing=False, error=ValidationError)
        for value in (db_path, keys_path, out_path, report_path)
    )
    if not db.is_file():
        raise ValidationError("database_not_regular")
    if not keys.is_file():
        raise ValidationError("key_file_not_regular")
    require_no_unmerged_wal(db)
    if out.exists() or report.exists():
        raise ValidationError("output_already_exists")
    if out == report:
        raise ValidationError("output_and_report_must_differ")
    size = db.stat().st_size
    if size < PAGE_SIZE or size % PAGE_SIZE:
        raise ValidationError("database_must_contain_complete_4096_byte_pages")
    private_parent(out)
    private_parent(report)
    temporary = None
    report_temporary = None
    output_published = False
    report_published = False
    key = mac_key = None
    try:
        key = load_single_key(keys, db)
        fd, filename = tempfile.mkstemp(prefix=".single-db-", suffix=".unverified", dir=out.parent)
        temporary = Path(filename)
        os.fchmod(fd, 0o600)
        digest = hashlib.sha256()
        with os.fdopen(fd, "wb") as writer, db.open("rb") as reader:
            first = reader.read(PAGE_SIZE)
            if len(first) != PAGE_SIZE or first.startswith(SQLITE_HEADER):
                raise ValidationError("encrypted_database_required")
            mac_key = page_mac_key(key, first)
            for number in range(1, size // PAGE_SIZE + 1):
                page = first if number == 1 else reader.read(PAGE_SIZE)
                if len(page) != PAGE_SIZE:
                    raise ValidationError("database_changed_or_truncated")
                digest.update(page)
                start = 16 if number == 1 else 0
                if not page_authenticated(page, number, mac_key):
                    raise ValidationError("page_authentication_failed")
                plain = AES.new(key, AES.MODE_CBC, page[4016:4032]).decrypt(page[start:4016])
                decoded = (SQLITE_HEADER if number == 1 else b"") + plain + bytes(RESERVE)
                if number == 1 and (decoded[16:18] != b"\x10\x00" or decoded[20] != RESERVE):
                    raise ValidationError("unexpected_decrypted_page_layout")
                writer.write(decoded)
            if reader.read(1):
                raise ValidationError("database_changed_or_extended")
            writer.flush()
            os.fsync(writer.fileno())
        metadata = sqlite_report(temporary.resolve())
        metadata.update({
            "verified": True, "database_count": 1, "page_size": PAGE_SIZE,
            "reserved_bytes_per_page": RESERVE, "authenticated_pages": size // PAGE_SIZE,
            "encrypted_source_sha256": digest.hexdigest(), "wal_applied": False,
            "scope": "copied_main_database_only", "message_content_exported": False,
            "contact_mapping_rows_exported": False,
        })
        fd, filename = tempfile.mkstemp(prefix=".single-db-report-", suffix=".tmp", dir=report.parent)
        report_temporary = Path(filename)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as writer:
            json.dump(metadata, writer, ensure_ascii=False, indent=2)
            writer.write("\n")
            writer.flush()
            os.fsync(writer.fileno())
        # Link publication refuses an existing destination, including a race.
        require_no_unmerged_wal(db)
        os.link(temporary, out)
        output_published = True
        os.link(report_temporary, report)
        report_published = True
        return metadata
    except BaseException:
        if output_published and not report_published:
            out.unlink(missing_ok=True)
        raise
    finally:
        for secret in (key, mac_key):
            if secret is not None:
                secret[:] = bytes(len(secret))
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        if report_temporary is not None:
            report_temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("db", "keys", "out", "report"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    previous_handlers = {}

    def interrupted(_signum, _frame):
        raise ValidationError("interrupted")

    try:
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            previous_handlers[signum] = signal.signal(signum, interrupted)
        result = decrypt_one(args.db, args.keys, args.out, args.report)
    except ValidationError as error:
        payload = {"verified": False, "error_code": str(error)}
        if str(error) == UNMERGED_WAL:
            payload["error"] = (
                "主库旁有非空或异常的写入日志（-wal），直接解密可能漏掉已提交消息。"
                "请先用 verified_wal_view.py 核对配对并生成独立副本，或改用日志已并入主库的完整备份。")
        print(json.dumps(payload, ensure_ascii=False))
        return 2
    except Exception:
        print(json.dumps({"verified": False, "error_code": "unexpected_local_error"}))
        return 2
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
    print(json.dumps({"verified": True, "authenticated_pages": result["authenticated_pages"],
                      "table_count": result["table_count"], "integrity_check": "ok", "wal_applied": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
