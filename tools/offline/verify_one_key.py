#!/usr/bin/env python3
"""Verify an existing single-database key against the first page of an offline copy."""
import argparse
import os
import stat
import tempfile

if __package__:
    from .checked_paths import checked_path
    from .decrypt_one_db import (
        PAGE_SIZE, SQLITE_HEADER, ValidationError, load_single_key, page_authenticated, page_mac_key,
    )
else:
    from checked_paths import checked_path
    from decrypt_one_db import (
        PAGE_SIZE, SQLITE_HEADER, ValidationError, load_single_key, page_authenticated, page_mac_key,
    )


def verified(page, key):
    if len(key) != 32 or len(page) != PAGE_SIZE or page.startswith(SQLITE_HEADER):
        return False
    mac_key = page_mac_key(key, page)
    try:
        return page_authenticated(page, 1, mac_key)
    finally:
        mac_key[:] = bytes(len(mac_key))


def verify_one(db_path, keys_path, report_path):
    db = checked_path(db_path, error=ValidationError)
    keys = checked_path(keys_path, error=ValidationError)
    report = checked_path(report_path, existing=False, error=ValidationError)
    if report.exists():
        raise ValidationError("output_already_exists")
    fd = os.open(db, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size < PAGE_SIZE or info.st_size % PAGE_SIZE:
            raise ValidationError("database_must_contain_complete_4096_byte_pages")
        page = stream.read(PAGE_SIZE)
    key = load_single_key(keys, db)
    try:
        if not verified(page, key):
            raise ValidationError("first_page_authentication_failed")
    finally:
        key[:] = bytes(len(key))

    report.parent.mkdir(mode=0o700, exist_ok=True)
    if stat.S_IMODE(report.parent.stat().st_mode) != 0o700:
        raise ValidationError("output_directory_must_be_0700")
    with tempfile.NamedTemporaryFile(dir=report.parent, prefix=".key-verification-") as staged:
        os.fchmod(staged.fileno(), 0o600)
        staged.write(b'{"verified": true, "authenticated_pages": 1}\n')
        staged.flush()
        os.fsync(staged.fileno())
        try:
            os.link(staged.name, report)
        except FileExistsError:
            raise ValidationError("output_already_exists") from None


def main():
    parser = argparse.ArgumentParser(description="使用已有的单库密钥 JSON 验证离线数据库副本的第一页。")
    parser.add_argument("--db", required=True)
    parser.add_argument("--keys", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    try:
        verify_one(args.db, args.keys, args.report)
    except ValidationError as exc:
        parser.exit(2, f"单库密钥核验失败（{exc}）。\n")
    except OSError:
        parser.exit(2, "单库密钥核验失败，请检查文件权限与输出目录。\n")
    print("第一页验签通过，已保存核验结果。")


if __name__ == "__main__":
    main()
