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
    if script.name == "a7c2_gui.py":
        env.pop("A7C2_UNLOCK_UNIVERSAL_LIVE", None)
        env.pop("A7C2_PINNED_SERIAL_SHA256", None)
        env["PYTHONUTF8"] = "1"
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


def _session_commands(commands) -> None:
    def add(name, help_text):
        return commands.add_parser(name, help=help_text, description=help_text, allow_abbrev=False)

    workers = add("prepare-workers", "校验或本地编译三个 AArch64 C 工作库")
    workers.add_argument("--force", action="store_true", help="强制重新编译三个本地 C 工作库")
    usb = add("usb-check", "只读 USB 稳定性检测（默认离线计划，--live 联机只读）")
    usb.add_argument("--rounds", type=int, default=3)
    usb.add_argument("--max-read-seconds", type=float, default=20.0)
    usb.add_argument("--live", action="store_true", help="联机执行多轮只读 SHA-256 稳定性校验")
    inject = add("inject", "端到端通用注入向导（默认离线演练；--live 支持断点续跑）")
    rollback = add("rollback", "端到端无损回滚与守卫卸载（默认离线演练；--live 断点续跑）")
    status = add("status", "读取会话断点，不连接相机")
    export = add("export-diagnostics", "导出脱敏的 JSON 和 Markdown 报告")
    for command in (inject, rollback, status, export):
        command.add_argument("--session-dir", type=Path, required=True)
    for command in (inject, rollback):
        command.add_argument("--baseline-dir", type=Path)
        command.add_argument("--live", action="store_true", help="联机执行（须同时通过全部知情确认与非零序列号绑定）")
        command.add_argument("--confirm-battery-over-50", action="store_true")
        command.add_argument("--confirm-firmware")
        command.add_argument("--i-understand-hardware-risks", dest="confirm_hardware_risks", action="store_true")
    inject.add_argument("--second-backup-dir", type=Path, help="离线演练不写入第二备份")
    inject.add_argument("--official-dir", type=Path)
    inject.add_argument("--profile", choices=("auto", "stock_201", "dev_custom_looks_201", "custom_201"),
                        default="auto")
    inject.add_argument("--skip-shim", action="store_true", help="仅构建和双向校验，跳过依赖 shim 的检查")
    export.add_argument("--out-zip", type=Path, required=True)
    add("gui", "打开图形界面")


def _session_command(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(ROOT))
    try:
        from aspect6.tools import universal_injector as workflow

        handlers = {
            "prepare-workers": workflow.prepare_workers,
            "usb-check": workflow.run_usb_check,
            "inject": workflow.run_inject,
            "rollback": workflow.run_rollback,
            "status": workflow.get_workflow_status,
            "export-diagnostics": workflow.export_diagnostics,
        }
        report = handlers[args.command](**{k: v for k, v in vars(args).items() if k != "command"})
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return report["exit_code"]
    except subprocess.CalledProcessError as exc:
        print(f"{exc.cmd} 失败，退出码 {exc.returncode}。", file=sys.stderr)
        return exc.returncode
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        print(f"{args.command} 失败，{exc}", file=sys.stderr)
        return 1
    finally:
        sys.path.pop(0)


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
    _session_commands(commands)
    args = parser.parse_args(argv)
    if args.command == "doctor":
        return _doctor(args)
    if args.command == "workbench":
        return _workbench(args)
    if args.command == "gui":
        return _run(ROOT / "aspect6/tools/a7c2_gui.py", [])
    return _session_command(args)


if __name__ == "__main__":
    if os.name == "nt":
        for stream in (sys.stdout, sys.stderr):
            stream.reconfigure(encoding="utf-8", newline="\n")
    raise SystemExit(main())
