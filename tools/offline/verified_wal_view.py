"""Validate a local database and its WAL, then make a standalone analysis copy."""
from pathlib import Path
import hashlib
import hmac
import json
import os
import sqlite3
import struct
import tempfile

if __package__:
    from .checked_paths import checked_path
else:
    from checked_paths import checked_path

PAGE_SIZE = 4096
FRAME_SIZE = 24 + PAGE_SIZE
WAL_VERSION = 3007000
SQLITE_HEADER = b"SQLite format 3\0"
INVALID_WAL = ("写入日志损坏、尚未提交或无法核对配对。"
               "请使用同一次完整备份的主库和日志，或重新取得已合并日志的备份。")
UNCONFIRMED_TAIL = ("写入日志出现无法确认的旧尾。请取得同一次备份的索引（-shm），"
                    "或重新取得日志已并入主库的完整备份。")


def checksum(data, endian, seed=(0, 0)):
    first, second = seed
    for left, right in struct.iter_unpack(endian + '2I', data):
        first = (first + left + second) & 0xffffffff
        second = (second + right + first) & 0xffffffff
    return first, second


def read_committed_pages(wal):
    if len(wal) < 32:
        raise ValueError(INVALID_WAL)
    magic, version, page_size = struct.unpack_from('>3I', wal)
    if magic not in (0x377f0682, 0x377f0683) or version != WAL_VERSION or page_size != PAGE_SIZE:
        raise ValueError(INVALID_WAL)
    endian = '<' if magic == 0x377f0682 else '>'
    running = checksum(wal[:24], endian)
    if running != struct.unpack_from('>2I', wal, 24):
        raise ValueError(INVALID_WAL)
    salt = wal[16:24]
    db_size = last_commit = valid = 0
    staged, committed = {}, {}
    offset = 32
    tail = 'complete'
    while offset < len(wal):
        header = wal[offset:offset + 24]
        if len(header) != 24:
            raise ValueError(INVALID_WAL)
        page = wal[offset + 24:offset + FRAME_SIZE]
        saved = struct.unpack_from('>2I', header, 16)
        following = (checksum(page, endian, checksum(header[:8], endian, running))
                     if len(page) == PAGE_SIZE else None)
        if header[8:16] != salt:
            # Frame salts are not part of the checksum. An exact match means the current frame is damaged.
            if following == saved:
                raise ValueError(INVALID_WAL)
            tail = 'different salt'
            break
        number, commit_pages = struct.unpack_from('>2I', header)
        if not number or following != saved:
            raise ValueError(INVALID_WAL)
        running = following
        offset += FRAME_SIZE
        valid += 1
        staged[number] = page
        if commit_pages:
            committed.update(staged)
            committed = {n: data for n, data in committed.items() if n <= commit_pages}
            staged.clear()
            last_commit, db_size = valid, commit_pages
    if last_commit != valid:
        raise ValueError("写入日志里还有未提交的记录。若微信仍在运行，请先彻底退出微信（⌘Q）后再试。")
    return committed, {'valid_frames': valid, 'last_committed_frame': last_commit,
                       'committed_db_pages': db_size, 'tail': tail}


def check_saved_index(shm_file, wal, summary):
    """Cross-check the shared index whenever one is supplied."""
    if shm_file.is_symlink():
        raise ValueError(INVALID_WAL)
    if not shm_file.exists():
        return 'absent'
    if not shm_file.is_file():
        raise ValueError(INVALID_WAL)
    with shm_file.open('rb') as stream:
        header = stream.read(96)
    if len(header) != 96 or header[:48] != header[48:] or header[12] != 1:
        raise ValueError(INVALID_WAL)
    first = header[:48]
    if first[32:40] != wal[16:24] or struct.unpack_from('<I', first)[0] != WAL_VERSION:
        raise ValueError(INVALID_WAL)
    if checksum(first[:40], '<') != struct.unpack_from('<2I', first, 40):
        raise ValueError(INVALID_WAL)
    frame, pages, crc_a, crc_b = struct.unpack_from('<4I', first, 16)
    if frame != summary['last_committed_frame'] or (frame and pages != summary['committed_db_pages']):
        raise ValueError(INVALID_WAL)
    if frame:
        last_header_at = 32 + (frame - 1) * FRAME_SIZE
        if (first[13] != (wal[3] == 0x83)
                or struct.unpack_from('<H', first, 14)[0] != PAGE_SIZE
                or (crc_a, crc_b) != struct.unpack_from('>2I', wal, last_header_at + 16)):
            raise ValueError(INVALID_WAL)
    return 'matches'


def load_pair_proof(wal_path, wal):
    pair = wal_path.with_name(wal_path.name + '-pair.json')
    if pair.is_symlink():
        raise ValueError(INVALID_WAL)
    if not pair.exists():
        return None
    if not pair.is_file():
        raise ValueError(INVALID_WAL)
    try:
        with pair.open('rb') as stream:
            data = stream.read(4097)
        proof = json.loads(data) if len(data) <= 4096 else None
        if proof['walSha256'] != hashlib.sha256(wal).hexdigest() or not isinstance(proof['databaseSha256'], str):
            raise ValueError(INVALID_WAL)
        return proof['databaseSha256']
    except (KeyError, OSError, TypeError, ValueError):
        raise ValueError(INVALID_WAL) from None


def view(database, output):
    source = checked_path(database)
    destination = checked_path(output, existing=False)
    wal_path = source.with_name(source.name + '-wal')
    shm_path = source.with_name(source.name + '-shm')
    size = source.stat().st_size
    if not size or size % PAGE_SIZE:
        raise ValueError(INVALID_WAL)
    if wal_path.is_symlink():
        raise ValueError(INVALID_WAL)
    if wal_path.exists() and not wal_path.is_file():
        raise ValueError(INVALID_WAL)
    if not wal_path.exists() or wal_path.stat().st_size == 0:
        return database, {'valid_frames': 0, 'last_committed_frame': 0, 'overlay_pages': 0,
                          'wal': 'empty or absent'}
    wal = wal_path.read_bytes()
    pages, summary = read_committed_pages(wal)
    summary['saved_index'] = check_saved_index(shm_path, wal, summary)
    if summary['tail'] == 'different salt':
        if summary['saved_index'] != 'matches':
            raise ValueError(UNCONFIRMED_TAIL)
        summary['tail'] = 'older generation'
    elif summary['saved_index'] == 'absent' and summary['last_committed_frame'] == 0:
        raise ValueError(INVALID_WAL)
    expected_main = load_pair_proof(wal_path, wal)

    final_size = summary['committed_db_pages'] * PAGE_SIZE if summary['last_committed_frame'] else size
    with source.open('rb') as main:
        header = main.read(100)
        plain = header.startswith(SQLITE_HEADER)
        if len(header) != 100 or (plain and header[16:18] != b'\x10\x00'):
            raise ValueError(INVALID_WAL)
        if 1 in pages:
            first = pages[1]
            if not hmac.compare_digest(header[:16], first[:16]):
                raise ValueError(INVALID_WAL)
            if plain:
                previous, = struct.unpack_from('>I', header, 24)
                current, = struct.unpack_from('>I', first, 24)
                if header[16:24] != first[16:24] or (current - previous) & 0xffffffff > 0x7fffffff:
                    raise ValueError(INVALID_WAL)
        growth = (final_size - size) // PAGE_SIZE
        if growth > 0 and growth != sum(n > size // PAGE_SIZE for n in pages):
            raise ValueError(INVALID_WAL)

        digest = hashlib.sha256()
        main.seek(0)
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if destination.parent.stat().st_mode & 0o077:
            raise ValueError('分析输出目录须仅本人可访问。')
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix='.wal-analysis-') as dest:
            for chunk in iter(lambda: main.read(1024 * 1024), b''):
                digest.update(chunk)
                dest.write(chunk)
            if dest.tell() != size or (expected_main is not None and digest.hexdigest() != expected_main):
                raise ValueError(INVALID_WAL)
            changed = 0
            for number, page in pages.items():
                position = (number - 1) * PAGE_SIZE
                dest.seek(position)
                if dest.read(PAGE_SIZE) != page:
                    dest.seek(position)
                    dest.write(page)
                    changed += 1
            dest.truncate(final_size)
            dest.flush()
            if plain:
                uri = Path(dest.name).resolve().as_uri() + '?mode=ro&immutable=1'
                db = sqlite3.connect(uri, uri=True)
                try:
                    db.execute('PRAGMA trusted_schema=OFF')
                    if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                        raise ValueError(INVALID_WAL)
                except sqlite3.Error:
                    raise ValueError(INVALID_WAL) from None
                finally:
                    db.close()
            os.fsync(dest.fileno())
            os.link(dest.name, destination)
    summary['overlay_pages'] = changed
    summary['changed_file_size'] = final_size != size
    return output, summary
