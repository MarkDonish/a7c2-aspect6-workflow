#!/usr/bin/env python3
"""Sony A7C II (ILCE-7CM2, FW 2.01) Aspect6 离线工作流。"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ASPECT6_LIVE_DEVICE_ENABLED = False
CAMERA_WRITE_ENABLED = False
ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = {
    "backup": ("guard/gate1/tools/gate1_readonly_probe.py", "Gate 1 只读备份预检（默认 --dry-run）"),
    "preflight": ("aspect6/tools/preflight_baseline.py", "检查本机 73 个备份文件及冲突"),
    "build": ("aspect6/tools/build_universal.py", "按备份自动选择配置并离线构建"),
    "guard": ("guard/m3/tools/gate2_live_m3.py", "Gate 2 守卫预检（默认 --dry-run）"),
    "apply": ("aspect6/applier/tools/gate3_live_aspect6.py", "Gate 3 写入器预检（默认 --dry-run）"),
}
BUILD_PACKAGES = ("PIL", "unicorn", "capstone", "elftools", "pytest", "ziglang")


def _run(script: Path, args: list[str]) -> int:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    # The shared build spec defaults to the macOS location of Arial Bold.
    if sys.platform == "win32" and script.name == "build_universal.py" and env.get("WINDIR"):
        font = Path(env["WINDIR"]) / "Fonts" / "arialbd.ttf"
        if font.is_file():
            env.setdefault("ASPECT6_ICON_FONT", str(font))
    return subprocess.run([sys.executable, "-B", str(script), *args], env=env).returncode


def _doctor(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(ROOT))
    try:
        from guard.gate1.tools.usb_transport import diagnose_host_environment
    finally:
        sys.path.pop(0)

    report = diagnose_host_environment(platform_name=args.platform)
    report["live_device_enabled"] = ASPECT6_LIVE_DEVICE_ENABLED
    report["build_packages"] = {
        name: importlib.util.find_spec(name) is not None for name in BUILD_PACKAGES
    }
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    def status(found: bool) -> str:
        return "已找到" if found else "未找到"

    print(f"A7C II 离线体检 · {report['os']} · Python {report['python']}")
    if args.platform and args.platform != sys.platform:
        print("已切换平台指引，依赖检查仍基于当前电脑。")
    print(f"USB 枚举 = {report['usb_enumerated']}    相机写入 = {report['camera_write_enabled']}"
          f"    实机开关 = {report['live_device_enabled']}")
    for label, key in (("构建与测试包", "build_packages"), ("系统工具", "tools")):
        print(label)
        for name, available in report[key].items():
            print(f"  {name}  {status(available)}")
    print("可选连接依赖（离线流程无需连接相机）")
    print(f"  PyUSB  {status(report['pyusb'])}    libusb  {status(report['libusb']['available'])}")
    print(f"  Sony-PMCA-RE  {status(report['pmca']['importable'])}")
    print(f"  A7C2_PINNED_SERIAL_SHA256  {report['pinned_serial_sha256']}")
    print(report["driver_guidance"])
    return 0


def _workbench(args: argparse.Namespace) -> int:
    file = ROOT / "workbench" / ("aspect6_backup.py" if args.backup_gui else "index.html")
    if not file.is_file():
        print(f"未找到 workbench/{file.name}，请使用带 workbench 目录的完整发布包。"
              "其他离线命令仍可使用。", file=sys.stderr)
        return 1
    if args.backup_gui:
        return _run(file, [])
    print(file)
    if args.open:
        import webbrowser

        if not webbrowser.open(file.as_uri()):
            print("浏览器未能启动，请手动打开上面的本地文件。", file=sys.stderr)
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # Leave the complete child argument vector (including --help) to its own parser.
    if argv and argv[0] in SCRIPTS:
        command, *forward = argv
        if command in ("backup", "guard", "apply"):
            modes = {"--live", "--dry-run"}
            if command != "apply":
                modes.add("--cleanup-only")
            if modes.isdisjoint(forward):
                forward.insert(0, "--dry-run")
        return _run(ROOT / SCRIPTS[command][0], forward)

    parser = argparse.ArgumentParser(
        description=__doc__, allow_abbrev=False,
        epilog="用 <子命令> --help 查看参数。离线流程请勿使用 --live 或 --cleanup-only。",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    doctor = commands.add_parser("doctor", help="环境体检，不枚举 USB", allow_abbrev=False)
    doctor.add_argument("--json", action="store_true", help="输出 JSON")
    doctor.add_argument("--platform", choices=("darwin", "win32", "linux"), help="指定要查看的系统指引")
    for name, (_, help_text) in SCRIPTS.items():
        commands.add_parser(name, help=help_text, add_help=False)
    workbench = commands.add_parser("workbench", help="电脑端离线工作台或文件备份助手", allow_abbrev=False)
    options = workbench.add_mutually_exclusive_group()
    options.add_argument("--backup-gui", action="store_true", help="启动文件备份助手")
    options.add_argument("--print-path", action="store_true", help="仅打印本地网页路径（默认）")
    options.add_argument("--open", action="store_true", help="打印路径并用默认浏览器打开本地网页")
    args = parser.parse_args(argv)
    if args.command == "doctor":
        return _doctor(args)
    return _workbench(args)


if __name__ == "__main__":
    raise SystemExit(main())
