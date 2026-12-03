#!/usr/bin/env python3
"""Launch one explicitly selected local executable under LLDB; capture only
PBKDF arguments matching salts from a single selected local encrypted database
sample. Save verified raw keys privately; never print secrets.

Does not attach to arbitrary processes, copy or resign applications, disable
SIP, obtain privileges, or persist administrator credentials.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
import time

try:
    from tools.offline.checked_paths import checked_path
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from checked_paths import checked_path


SQLITE_HEADER = b"SQLite format 3\x00"


def emit(kind, **kw):
    print(json.dumps(dict(type=kind, **kw)), flush=True)


def verified(key, page):
    if len(key) != 32 or len(page) != 4096:
        return False
    mac_salt = bytes(x ^ 0x3A for x in page[:16])
    mac_key = hashlib.pbkdf2_hmac("sha512", key, mac_salt, 2, 32)
    actual = hmac.new(mac_key, page[16:4032] + b"\x01\x00\x00\x00", hashlib.sha512).digest()
    return hmac.compare_digest(actual, page[4032:4096])


def _checked_existing_dir(value):
    path = checked_path(value, existing=False, error=RuntimeError)
    if not path.is_dir():
        raise RuntimeError("db_root_not_directory")
    return path


def load_single_encrypted_sample(db_root):
    root = _checked_existing_dir(db_root)
    candidates = sorted(root.rglob("*.db"))
    if len(candidates) != 1:
        raise RuntimeError("exactly one regular database sample is required")
    sample = candidates[0]
    checked_sample = checked_path(sample, existing=True, error=RuntimeError)
    if root not in checked_sample.parents:
        raise RuntimeError("exactly one regular database sample is required")
    with checked_sample.open("rb") as f:
        page = f.read(4096)
    if len(page) != 4096 or page.startswith(SQLITE_HEADER):
        raise RuntimeError("exactly one encrypted database sample is required")
    return [(str(checked_sample.relative_to(root)), page)]


def private_json(path, data):
    p = checked_path(path, existing=False, error=RuntimeError)
    if p.exists() or p.is_symlink():
        raise RuntimeError("output already exists; select a new private filename")
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if p.parent.stat().st_mode & 0o077:
        raise RuntimeError("existing output directory is not private")
    tmp = p.with_suffix(".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, p)
    finally:
        if tmp.exists():
            tmp.unlink()


def main():
    import lldb

    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--db-root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=int, default=150)
    args = ap.parse_args()

    out_path = checked_path(args.out, existing=False, error=RuntimeError)
    if out_path.exists() or out_path.is_symlink():
        raise RuntimeError("output already exists; select a new private filename")
    exe = checked_path(args.exe, existing=True, error=RuntimeError)
    rows = load_single_encrypted_sample(args.db_root)

    salts = {page[:16] for _, page in rows}
    macsalts = {bytes(x ^ 0x3A for x in s): s for s in salts}
    found = {}
    counts = {"pbkdf_calls": 0, "matched_salt_calls": 0}
    os.umask(0o077)
    debugger = lldb.SBDebugger.Create()
    debugger.SetAsync(True)
    debugger.SkipLLDBInitFiles(True)
    listener = debugger.GetListener()
    target = debugger.CreateTarget(str(exe))
    if not target.IsValid():
        raise RuntimeError("invalid launch target")
    bp = target.BreakpointCreateByName("CCKeyDerivationPBKDF")
    if not bp.IsValid():
        raise RuntimeError("breakpoint creation failed")
    launch = lldb.SBLaunchInfo([])
    launch.AddSuppressFileAction(0, True, False)
    launch.AddSuppressFileAction(1, False, True)
    launch.AddSuppressFileAction(2, False, True)
    launch.SetWorkingDirectory(str(exe.parent))
    err = lldb.SBError()
    process = None
    try:
        process = target.Launch(launch, err)
        if err.Fail() or not process.IsValid():
            emit("launch_failed", error=err.GetCString())
            return 2
        emit(
            "launched",
            pid=process.GetProcessID(),
            database_count=len(rows),
            breakpoint_locations=bp.GetNumLocations(),
        )
        deadline = time.monotonic() + min(max(args.timeout, 10), 300)
        last_update = time.monotonic()

        def mem(addr, size):
            e = lldb.SBError()
            b = process.ReadMemory(addr, size, e)
            return bytes(b) if e.Success() and len(b) == size else b""

        while time.monotonic() < deadline:
            event = lldb.SBEvent()
            if not listener.WaitForEvent(1, event):
                if time.monotonic() - last_update > 15:
                    emit("waiting", verified_databases=len(found), **counts)
                    last_update = time.monotonic()
                continue
            if not lldb.SBProcess.EventIsProcessEvent(event):
                continue
            state = lldb.SBProcess.GetStateFromEvent(event)
            if state in (lldb.eStateExited, lldb.eStateCrashed, lldb.eStateDetached):
                emit("process_ended", state=state, exit_status=process.GetExitStatus())
                break
            if state == lldb.eStateStopped:
                handled = False
                for thread in process:
                    reason = thread.GetStopReason()
                    if reason in (lldb.eStopReasonNone, lldb.eStopReasonInvalid):
                        continue
                    if (
                        reason != lldb.eStopReasonBreakpoint
                        or thread.GetStopReasonDataCount() < 2
                        or thread.GetStopReasonDataAtIndex(0) != bp.GetID()
                    ):
                        raise RuntimeError("unexpected thread stop; ending the bounded capture")
                    handled = True
                    counts["pbkdf_calls"] += 1
                    frame = thread.GetFrameAtIndex(0)
                    reg = lambda name: frame.FindRegister(name).GetValueAsUnsigned()
                    if not target.GetTriple().startswith("arm64"):
                        raise RuntimeError("only arm64 capture implemented")
                    pp, pl, sp, sl, prf, rounds = [reg("x" + str(i)) for i in range(1, 7)]
                    if not (sl == 16 and 0 < pl <= 256 and prf == 5 and rounds in (2, 256000)):
                        continue
                    salt_arg = mem(sp, 16)
                    salt = salt_arg if rounds == 256000 else macsalts.get(salt_arg)
                    if salt not in salts:
                        continue
                    counts["matched_salt_calls"] += 1
                    secret = mem(pp, pl)
                    if len(secret) != pl:
                        continue
                    key = (
                        hashlib.pbkdf2_hmac("sha512", secret, salt, 256000, 32)
                        if rounds == 256000
                        else secret
                    )
                    if len(key) != 32:
                        continue
                    changed = False
                    for rel, page in rows:
                        if rel not in found and page[:16] == salt and verified(key, page):
                            found[rel] = {"enc_key": key.hex()}
                            changed = True
                    if changed:
                        private_json(out_path, {"keys": found})
                        emit(
                            "verified_progress",
                            verified_databases=len(found),
                            total_databases=len(rows),
                            **counts,
                        )
                if not handled:
                    raise RuntimeError("unexpected stop; ending the bounded capture")
                # Resume only this launched process; no external attach or process-name cleanup.
                e = process.Continue()
                if e.Fail():
                    raise RuntimeError("could not resume launched process")
            if len(found) == len(rows):
                break
            if time.monotonic() - last_update > 15:
                emit("waiting", verified_databases=len(found), **counts)
                last_update = time.monotonic()
        emit("capture_finished", verified_databases=len(found), total_databases=len(rows), **counts)
        return 0 if found else 3
    finally:
        if process is not None and process.IsValid() and process.GetState() not in (
            lldb.eStateExited,
            lldb.eStateDetached,
            lldb.eStateInvalid,
        ):
            target.DeleteAllBreakpoints()
            detach_error = process.Detach(False)
            if detach_error.Success():
                emit("owned_process_detached", pid=process.GetProcessID())
            else:
                kill_error = process.Kill()
                emit(
                    "owned_process_kill_requested",
                    pid=process.GetProcessID(),
                    success=kill_error.Success(),
                )
        lldb.SBDebugger.Destroy(debugger)


if __name__ == "__main__":
    try:
        result = main()
    except Exception as e:
        emit("capture_error", error=str(e))
        result = 2
    raise SystemExit(result)
