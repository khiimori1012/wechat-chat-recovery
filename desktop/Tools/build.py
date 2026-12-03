"""Build a self-contained universal macOS app using Apple's toolchain and Python's standard library."""
import argparse
import hashlib
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ROOT.parent
APP_DISPLAY_NAME = "微信聊天恢复助手"
ZIP_PREFIX = "WeChatChatRecovery"
DEFAULT_VERSION = "1.0.0"
DEFAULT_BUILD = "1"
DEFAULT_BUNDLE_ID = "io.github.khiimori1012.wechat-chat-recovery"


def run(*args, capture=False):
    result = subprocess.run(
        list(map(str, args)),
        cwd=ROOT,
        check=True,
        capture_output=capture,
        text=capture,
    )
    return result.stdout if capture else ""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def audit_app(app_path: Path):
    binary = app_path / "Contents/MacOS/ChatRecovery"
    if not binary.is_file():
        raise SystemExit(f"缺少可执行文件：{binary}")

    # 1. Universal architecture verification (x86_64 + arm64)
    archs = set(run("xcrun", "lipo", "-archs", binary, capture=True).split())
    if archs != {"arm64", "x86_64"}:
        raise SystemExit(f"架构校验失败，预期 arm64 + x86_64，实际：{sorted(archs)}")

    # 2. Zero non-system dynamic library dependencies for both architectures
    for arch in ("arm64", "x86_64"):
        lines = run("xcrun", "otool", "-L", "-arch", arch, binary, capture=True).splitlines()[1:]
        if not lines:
            raise SystemExit(f"无法读取 {arch} 动态库依赖。")
        for line in lines:
            dep = line.strip().split(" ", 1)[0]
            if not (dep.startswith("/System/Library/") or dep.startswith("/usr/lib/")):
                raise SystemExit(f"检测到非系统动态库依赖（{arch}）：{dep}")
        strings = run("xcrun", "strings", "-a", "-arch", arch, binary, capture=True)
        if "WECHAT_RECOVERY_TEST_" in strings or "--test-key-lifecycle" in strings:
            raise SystemExit(f"正式包含测试开关（{arch}）。")

    # 3. Strict code signature check across all architectures
    run("codesign", "--verify", "--strict", "--all-architectures", app_path)


def ditto_zip(app_path: Path, zip_path: Path):
    if zip_path.exists():
        zip_path.unlink()
    run("ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", app_path, zip_path)


def verify_unpacked_zip(zip_path: Path, app_name: str):
    with tempfile.TemporaryDirectory(prefix="wechat-chat-recovery-unpack-") as tmp:
        unpack_dir = Path(tmp)
        run("ditto", "-x", "-k", zip_path, unpack_dir)
        unpacked_app = unpack_dir / app_name
        if not unpacked_app.is_dir():
            raise SystemExit(f"ditto 解压后未找到应用包：{unpacked_app}")
        audit_app(unpacked_app)
        demo_accounts = sorted((unpacked_app / "Contents/Resources/Demo").iterdir())
        if len(demo_accounts) < 2:
            raise SystemExit("解压后的应用包缺少内置虚构示例数据。")
        out = run(
            unpacked_app / "Contents/MacOS/ChatRecovery",
            "--compare",
            demo_accounts[0],
            demo_accounts[1],
            capture=True,
        )
        if '"missing" : 5' not in out:
            raise SystemExit("解压后的应用包 CLI 自检结果异常。")


def build(args):
    destination = Path(args.destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)

    app_name = APP_DISPLAY_NAME + ".app"
    zip_name = f"{ZIP_PREFIX}-{args.version}-macOS.zip"
    sha_name = zip_name + ".sha256"

    out_app = destination / app_name
    out_zip = destination / zip_name
    out_sha = destination / sha_name

    existing = [p for p in (out_app, out_zip, out_sha) if p.exists()]
    if existing:
        if not args.force:
            raise SystemExit(
                f"输出目录已存在旧产物（{', '.join(p.name for p in existing)}）。"
                "请指定新目录，或传入 --force 覆盖旧构建。"
            )

    with tempfile.TemporaryDirectory(prefix="wechat-chat-recovery-build-") as tmp:
        stage = Path(tmp)
        app = stage / app_name
        binary = app / "Contents/MacOS/ChatRecovery"
        resources = app / "Contents/Resources"
        resources.mkdir(parents=True)
        binary.parent.mkdir()

        # Parameterize Info.plist inside the staged bundle (source Info.plist remains untouched)
        plist_data = plistlib.loads((ROOT / "Info.plist").read_bytes())
        plist_data["CFBundleIdentifier"] = args.bundle_id
        plist_data["CFBundleShortVersionString"] = args.version
        plist_data["CFBundleVersion"] = str(args.build)
        plist_data["CFBundleDisplayName"] = APP_DISPLAY_NAME
        plist_data["CFBundleName"] = APP_DISPLAY_NAME
        (app / "Contents/Info.plist").write_bytes(plistlib.dumps(plist_data))

        run(sys.executable, "-B", "Tools/demo.py", resources / "Demo")
        cache = stage / "modules"
        sources = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "Sources").glob("*.swift"))
        parts = []
        for arch in ("arm64", "x86_64"):
            target = arch + "-apple-macos13.0"
            obj = stage / (arch + ".o")
            part = stage / arch
            swift_flags = ["-D", "CHAT_RECOVERY_TEST_HOOKS"] if args.test_hooks else []
            run("xcrun", "clang", "-O2", "-target", target, "-c", "Sources/Pages.c", "-o", obj)
            run(
                "xcrun", "swiftc", "-swift-version", "5", "-O", "-whole-module-optimization",
                "-target", target, "-module-name", "ChatRecovery", "-module-cache-path", cache, *swift_flags,
                "-import-objc-header", "Sources/Pages.h", *sources, obj,
                "-lsqlite3", "-framework", "Security", "-o", part,
            )
            run("xcrun", "strip", "-S", "-x", part)
            parts.append(part)
        run("xcrun", "lipo", "-create", *parts, "-output", binary)

        run("xcrun", "swift", "-module-cache-path", cache, "Tools/icon.swift", stage)
        chunks = []
        for kind, size in (
            ("icp4", 16), ("icp5", 32), ("icp6", 64),
            ("ic07", 128), ("ic08", 256), ("ic09", 512), ("ic10", 1024),
        ):
            png = (stage / f"{size}.png").read_bytes()
            chunks.append(kind.encode("ascii") + struct.pack(">I", 8 + len(png)) + png)
        body = b"".join(chunks)
        (resources / "ChatRecovery.icns").write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)

        # Code signing: ad-hoc ("-") vs Developer ID (hardened runtime + secure timestamp)
        sign_cmd = ["codesign", "--force", "--sign", args.sign_identity]
        if args.sign_identity == "-":
            sign_cmd.append("--timestamp=none")
        else:
            sign_cmd.extend(["--options", "runtime", "--timestamp"])
        sign_cmd.append(app)
        run(*sign_cmd)

        if args.test_hooks:
            run("ditto", app, out_app)
            print(f"TEST APP: {out_app}")
            return

        audit_app(app)

        staged_zip = stage / zip_name
        ditto_zip(app, staged_zip)

        # Optional Apple notarization pipeline (when Developer ID + notarytool keychain profile are supplied)
        if args.notarize_profile:
            if args.sign_identity == "-":
                raise SystemExit("启用 --notarize-profile 公证时，必须通过 --sign-identity 指定有效的 Apple Developer ID 证书。")
            run("xcrun", "notarytool", "submit", staged_zip,
                "--keychain-profile", args.notarize_profile, "--wait")
            run("xcrun", "stapler", "staple", app)
            run("xcrun", "stapler", "validate", app)
            run("spctl", "--assess", "--type", "execute", "--verbose", app)
            # Re-pack the stapled .app with ditto and re-audit
            audit_app(app)
            ditto_zip(app, staged_zip)

        if not args.no_verify_unpack:
            verify_unpacked_zip(staged_zip, app_name)

        digest = sha256_file(staged_zip)
        for path in existing:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
        run("ditto", app, out_app)
        shutil.copyfile(staged_zip, out_zip)
        out_sha.write_text(f"{digest}  {zip_name}\n", encoding="utf-8")

    print(f"APP: {out_app}")
    print(f"ZIP: {out_zip}")
    print(f"SHA256: {out_sha} ({digest})")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "destination",
        nargs="?",
        default=None,
        help="Output directory for .app, .zip and .sha256 (default: <repo>/dist).",
    )
    parser.add_argument("--version", default=DEFAULT_VERSION, help="CFBundleShortVersionString (default: 1.0.0)")
    parser.add_argument("--build", default=DEFAULT_BUILD, help="CFBundleVersion (default: 1)")
    parser.add_argument("--bundle-id", default=DEFAULT_BUNDLE_ID, help="CFBundleIdentifier")
    parser.add_argument("--sign-identity", default="-", help="Code signing identity ('-' for ad-hoc)")
    parser.add_argument("--notarize-profile", default=None, help="Keychain profile name for xcrun notarytool")
    parser.add_argument("--no-verify-unpack", action="store_true", help="Skip ditto unpack self-check")
    parser.add_argument("--force", action="store_true", help="Overwrite existing outputs in destination")
    parser.add_argument("--test-hooks", action="store_true", help="Build a test-only app in an explicit temporary output directory")
    args = parser.parse_args(argv)
    if args.test_hooks and (
        args.destination is None or Path(args.destination).resolve().is_relative_to(REPO_ROOT / "dist")
        or args.sign_identity != "-" or args.notarize_profile or args.force
    ):
        parser.error("--test-hooks requires a separate empty output directory and an ad-hoc signature")
    if args.destination is None:
        args.destination = str(REPO_ROOT / "dist")
    return args


if __name__ == "__main__":
    build(parse_args(sys.argv[1:]))
