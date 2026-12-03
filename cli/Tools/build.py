"""Build and audit the standalone macOS command-line program."""
import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BINARY = "wechat-chat-recovery"
ARCHITECTURES = {"arm64", "x86_64"}
TEST_MARKERS = ("WECHAT_RECOVERY_TEST_", "--test-key-", "--test-account-selection", "save_applied_manifest")


def run(*args, capture=False):
    result = subprocess.run(
        list(map(str, args)), cwd=ROOT, check=True, capture_output=capture, text=capture,
    )
    return result.stdout


def audit_binary(binary, expected_arches=None):
    arches = set(run("xcrun", "lipo", "-archs", binary, capture=True).split())
    if not arches or not arches.issubset(ARCHITECTURES) or (expected_arches and arches != expected_arches):
        raise ValueError(f"二进制架构校验失败（实际为 {sorted(arches)}）。")
    for arch in sorted(arches):
        lines = run("xcrun", "otool", "-L", "-arch", arch, binary, capture=True).splitlines()[1:]
        dependencies = [line.strip().split(" ", 1)[0] for line in lines]
        if not dependencies or any(
            not lib.startswith(("/System/Library/", "/usr/lib/"))
            or any(gui in lib for gui in ("/AppKit.framework/", "/SwiftUI.framework/"))
            for lib in dependencies
        ):
            raise ValueError(f"{arch} 含非系统动态库或窗口框架，或无法核对依赖。")
        strings = run("xcrun", "strings", "-a", "-arch", arch, binary, capture=True)
        if any(marker in strings for marker in TEST_MARKERS):
            raise ValueError(f"{arch} 正式构建含测试开关。")
    return arches


def build(args):
    native = platform.machine()
    if sys.platform != "darwin" or native not in ARCHITECTURES:
        raise ValueError("需要 Apple 芯片或 Intel 芯片的 macOS，以及 Apple 命令行开发工具。")
    production_directory = ROOT.parent / "build"
    destination = (args.destination or production_directory).resolve()
    if args.test_hooks and (not args.destination or destination.is_relative_to(production_directory.resolve())):
        raise ValueError("测试构建必须使用单独的临时输出目录。")
    destination.mkdir(parents=True, exist_ok=True)
    output = destination / BINARY
    if (output.exists() or output.is_symlink()) and not args.force:
        raise ValueError("输出已存在，请指定新目录或使用 --force 重编。")

    arches = ARCHITECTURES if args.universal else {native}
    swift_flags = ["-D", "CHAT_RECOVERY_TEST_HOOKS"] if args.test_hooks else []
    sources = sorted((ROOT / "Sources").glob("*.swift"))
    with tempfile.TemporaryDirectory(prefix=".cli-build-", dir=destination) as temp:
        stage = Path(temp)
        parts = []
        for arch in sorted(arches):
            target = arch + "-apple-macos13.0"
            obj = stage / (arch + ".o")
            part = stage / arch
            run("xcrun", "clang", "-O2", "-target", target, "-c", "Sources/Pages.c", "-o", obj)
            run(
                "xcrun", "swiftc", "-swift-version", "5", "-O", "-whole-module-optimization",
                "-target", target, "-module-name", "ChatRecovery",
                "-module-cache-path", stage / "modules", *swift_flags, "-import-objc-header", "Sources/Pages.h",
                *sources, obj, "-lsqlite3", "-framework", "Security", "-framework", "CoreFoundation", "-o", part,
            )
            run("xcrun", "strip", "-S", "-x", part)
            parts.append(part)

        executable = stage / BINARY
        if args.universal:
            run("xcrun", "lipo", "-create", *parts, "-output", executable)
        else:
            parts[0].rename(executable)
        run("codesign", "--force", "--sign", "-", executable)
        if not args.test_hooks:
            audit_binary(executable, arches)
        if args.force:
            executable.replace(output)
        else:
            os.link(executable, output)
    print(f"{output} ({', '.join(sorted(arches))})")


def main():
    parser = argparse.ArgumentParser(description="用 macOS 系统组件编译聊天恢复命令行。")
    parser.add_argument("destination", nargs="?", type=Path, help="输出目录，默认 build/")
    parser.add_argument("--force", action="store_true", help="替换已有同名构建")
    parser.add_argument("--universal", action="store_true", help="构建 Apple 芯片与 Intel 双架构")
    parser.add_argument("--test-hooks", action="store_true", help=argparse.SUPPRESS)
    try:
        build(parser.parse_args())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"{exc}\n")


if __name__ == "__main__":
    main()
