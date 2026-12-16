#!/usr/bin/env python3
"""Sony ILCE-7CM2 · FW 2.01 · Aspect6 桌面工作流与离线预演。"""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading


ASPECT6_LIVE_DEVICE_ENABLED = False
CAMERA_WRITE_ENABLED = False
WORKFLOW_PY = Path(__file__).resolve().with_name("a7c2_workflow.py")
TABS = ("环境与驱动", "一键通用注入（断点续跑）", "一键无损回滚与卸载", "电脑端工作台", "日志与诊断导出")
PROFILES = ("auto", "stock_201", "dev_custom_looks_201", "custom_201")
CONFIRMATIONS = ("固件版本为 2.01", "电池电量高于 50%", "理解硬件风险")


def validate_live_checkboxes(fw_201: bool, battery_50: bool, hardware_risks: bool) -> None:
    values = (fw_201, battery_50, hardware_risks)
    missing = [name for name, value in zip(CONFIRMATIONS, values) if value is not True]
    if missing:
        raise ValueError("尚未确认以下事项\n" + "\n".join(missing))


def format_cold_reboot_notice(platform_name: str | None = None) -> str:
    notice = "确认可以安全断电后，拔 USB → 关机 → 拔电池至少 60 秒 → 装回电池冷启。"
    if (platform_name or sys.platform) == "win32":
        return "Windows 出现 054C:096F 时需拔电池冷启。\n" + notice
    return notice


def _command(name: str, *args: str, python_exe: str | None = None) -> list[str]:
    return [python_exe or sys.executable, "-B", str(WORKFLOW_PY), name, *args]


def _path(value, label: str) -> str:
    if not isinstance(value, (str, os.PathLike)):
        raise ValueError(f"请填写{label}。")
    path = os.fspath(value)
    if not isinstance(path, str) or not path.strip() or path.startswith("-") or any(c in path for c in "\0\r\n"):
        raise ValueError(f"请填写有效的{label}。")
    return path


def build_usb_check_command(*, rounds: int = 3, max_read_seconds: float = 20.0,
                            live: bool = False, python_exe: str | None = None) -> list[str]:
    if type(rounds) is not int or rounds < 2:
        raise ValueError("稳定性检测至少需要两轮。")
    if (type(max_read_seconds) not in (int, float) or not math.isfinite(max_read_seconds)
            or max_read_seconds <= 0):
        raise ValueError("读取时限必须为有限的正数。")
    if type(live) is not bool:
        raise ValueError("请明确选择离线或联机只读检测。")
    cmd = _command("usb-check", "--rounds", str(rounds), "--max-read-seconds",
                   str(max_read_seconds), python_exe=python_exe)
    if live:
        cmd.append("--live")
    return cmd


def _session_command(name, session_dir, baseline_dir, live, fw_201, battery_50, hardware_risks, python_exe):
    if type(live) is not bool:
        raise ValueError("请明确选择离线演练或实机执行。")
    if live:
        validate_live_checkboxes(fw_201, battery_50, hardware_risks)
    cmd = _command(name, "--session-dir", _path(session_dir, "会话目录"), python_exe=python_exe)
    if baseline_dir is not None:
        cmd.extend(("--baseline-dir", _path(baseline_dir, "基线目录")))
    if live:
        cmd.extend(("--live", "--confirm-battery-over-50", "--confirm-firmware", "2.01",
                    "--i-understand-hardware-risks"))
    return cmd


def build_inject_command(*, session_dir, baseline_dir=None, second_backup_dir=None, official_dir=None,
                         profile="auto", live=False, fw_201=False, battery_50=False, hardware_risks=False,
                         python_exe: str | None = None) -> list[str]:
    cmd = _session_command("inject", session_dir, baseline_dir, live, fw_201, battery_50,
                           hardware_risks, python_exe)
    if second_backup_dir is not None:
        cmd.extend(("--second-backup-dir", _path(second_backup_dir, "第二备份目录")))
    if official_dir is not None:
        cmd.extend(("--official-dir", _path(official_dir, "官方参考目录")))
    if profile not in PROFILES:
        raise ValueError("请选择列表中的配置。")
    return [*cmd, "--profile", profile]


def build_rollback_command(*, session_dir, baseline_dir=None, live=False, fw_201=False, battery_50=False,
                           hardware_risks=False, python_exe: str | None = None) -> list[str]:
    return _session_command("rollback", session_dir, baseline_dir, live, fw_201, battery_50,
                            hardware_risks, python_exe)


def build_export_diagnostics_command(*, session_dir, out_zip, python_exe: str | None = None) -> list[str]:
    session = _path(session_dir, "会话目录")
    output = _path(out_zip, "诊断包路径")
    if Path(output).suffix.lower() != ".zip":
        raise ValueError("请选择 .zip 文件。")
    return _command("export-diagnostics", "--session-dir", session, "--out-zip", output,
                    python_exe=python_exe)


def _verify_workers() -> dict:
    """Use the workflow's validator with a runner that cannot start a build."""
    if __package__:
        from .universal_injector import prepare_workers
    else:
        from universal_injector import prepare_workers

    def no_build(*_):
        raise RuntimeError("本地工作库缺失或校验失败。已停止，未执行重建。")

    report = prepare_workers(runner=no_build)
    if (report.get("status") != "WORKERS_VERIFIED" or len(report.get("workers", {})) != 3
            or report.get("rebuilt") or report.get("usb_enumerated") is not False):
        raise RuntimeError("未能确认 3 份本地工作库。")
    return {"status": report["status"], "verified": 3, "usb_enumerated": False}


def _stream(command: list[str], messages: queue.Queue, *, live_confirmed: bool = False) -> None:
    """The worker owns the process and pipes. Only the Tk thread touches widgets."""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1",
           "PYTHONIOENCODING": "utf-8"}
    is_live_write = (
        live_confirmed is True
        and len(command) > 3
        and command[3] in ("inject", "rollback")
        and "--live" in command
        and "--i-understand-hardware-risks" in command
    )
    if is_live_write:
        env["A7C2_UNLOCK_UNIVERSAL_LIVE"] = "1"
    else:
        env.pop("A7C2_UNLOCK_UNIVERSAL_LIVE", None)
        env.pop("A7C2_PINNED_SERIAL_SHA256", None)
    result = 1
    try:
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                              errors="replace", env=env) as proc:
            for line in proc.stdout:
                messages.put(line)
            result = proc.wait()
    except (ImportError, OSError, ValueError, RuntimeError) as exc:
        messages.put(f"无法执行工作流，{exc}\n")
    finally:
        messages.put(result)


def _guidance(platform: str) -> str:
    if platform == "win32":
        return ("普通存储模式 054C:0E8A 请保留 USBSTOR 驱动。\n"
                "仅服务模式 054C:0336 可用 Zadig 绑定 WinUSB 或 libusbK。")
    if platform == "darwin":
        return ("联机只读检测前请关闭“照片”（Photos）和“图像捕捉”（Image Capture）。\n"
                "USB 访问可能需要 sudo 权限。请勿以管理员身份启动整个桌面程序。")
    return "离线体检无需连接相机，也无需安装 USB 驱动。"


class _Desktop:
    def __init__(self, root, tk, ttk, filedialog, messagebox, scrolledtext):
        self.root, self.tk, self.ttk = root, tk, ttk
        self.files, self.dialogs = filedialog, messagebox
        self.session, self.baseline = tk.StringVar(), tk.StringVar()
        self.second, self.official = tk.StringVar(), tk.StringVar()
        self.profile = tk.StringVar(value=PROFILES[0])
        self.state = tk.StringVar(value="就绪")
        self.actions = []
        self.live_controls = []
        self.busy = False
        self.messages = queue.Queue(maxsize=512)
        root.title("Aspect6  ·  Sony A7C II")
        root.protocol("WM_DELETE_WINDOW", self.close)
        frame = ttk.Frame(root, padding=(18, 12))
        frame.pack(fill="both", expand=True)
        header = ttk.Frame(frame)
        header.pack(fill="x", pady=(0, 10))
        ttk.Label(header, text="Aspect6    /    ILCE-7CM2    ·    FW 2.01", font="TkHeadingFont").pack(side="left")
        ttk.Label(header, text="静态写锁 False · 实机需双确认").pack(side="right")
        notebook = ttk.Notebook(frame)
        notebook.pack(fill="x")
        for name, populate in zip(TABS, (self.environment, self.inject, self.rollback,
                                         self.workbench, self.diagnostics)):
            tab = ttk.Frame(notebook, padding=(16, 12))
            notebook.add(tab, text=name)
            populate(tab)
        bar = ttk.Frame(frame)
        bar.pack(fill="x", pady=(12, 6))
        ttk.Label(bar, text="运行日志", font="TkHeadingFont").pack(side="left")
        ttk.Label(bar, textvariable=self.state).pack(side="right")
        self.log = scrolledtext.ScrolledText(frame, height=10, width=98, padx=10, pady=8,
                                            wrap="word", font="TkTextFont", state="disabled")
        self.log.pack(fill="both", expand=True)
        root.update_idletasks()
        root.minsize(min(root.winfo_reqwidth(), root.winfo_screenwidth() - 60), root.winfo_reqheight() - 90)

    def note(self, tab, text):
        self.ttk.Label(tab, text=text, justify="left", wraplength=740).pack(anchor="w", pady=(0, 10))

    def row(self, tab):
        row = self.ttk.Frame(tab)
        row.pack(fill="x", pady=3)
        return row

    def action(self, row, title, build):
        button = self.ttk.Button(row, text=title, command=lambda: self.start(build))
        button.pack(side="left", padx=(0, 8))
        self.actions.append(button)

    def picker(self, tab, title, var):
        def select():
            path = self.files.askdirectory(parent=self.root, title=title, mustexist=var is not self.session)
            if path:
                var.set(path)

        row = self.row(tab)
        self.ttk.Label(row, text=title, width=21).pack(side="left")
        self.ttk.Entry(row, textvariable=var).pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.ttk.Button(row, text="选择目录…", command=select).pack(side="left")

    def environment(self, tab):
        self.note(tab, "请保持相机断开。先检查电脑环境并校验/编译 3 份本地 AArch64 工作库，再查看 USB 检测计划。")
        row = self.row(tab)
        self.action(row, "环境体检", lambda: _command("doctor"))
        self.action(row, "校验 / 准备工作库", lambda: _command("prepare-workers"))
        self.action(row, "强制重建工作库", lambda: _command("prepare-workers", "--force"))
        self.action(row, "USB 离线演练", build_usb_check_command)
        self.action(row, "联机只读检测…", self.confirm_usb)
        box = self.ttk.LabelFrame(tab, text="连接与驱动", padding=(12, 10))
        box.pack(fill="x", pady=12)
        self.note(box, _guidance(sys.platform))
        self.note(box, format_cold_reboot_notice())
        self.note(tab, "缺失的工作库会自动用本地 ziglang 编译（零 USB 枚举）。联机只读检测会访问 USB，需要另行确认。")

    def confirm_usb(self):
        if self.dialogs.askyesno("确认联机只读检测", "本次会访问 USB 设备，进行 3 轮只读检测。现在开始吗？",
                                 parent=self.root, default="no", icon="warning"):
            return build_usb_check_command(live=True)

    def checklist(self, tab, operation):
        box = self.ttk.LabelFrame(tab, text="实机执行双确认（默认关闭 · 全部勾选并弹窗确认后才启动）", padding=(10, 6))
        box.pack(fill="x", pady=(10, 0))
        checks = [self.tk.BooleanVar(value=False) for _ in CONFIRMATIONS]

        def refresh():
            live_btn.state(["!disabled" if (not self.busy and all(var.get() for var in checks)) else "disabled"])

        def reset(*_):
            for var in checks:
                var.set(False)
            refresh()

        def build_live():
            validate_live_checkboxes(*(var.get() for var in checks))
            prompt = (
                f"即将对连接的 Sony A7C II (FW 2.01) 执行实机{operation}。\n"
                "请确认已备份双份基线、电量 > 50%、且知悉 P0-01（Linux 启动前掉电撕裂）尚未硬件验证。\n\n"
                f"{format_cold_reboot_notice()}\n\n"
                "确定继续吗？"
            )
            try:
                if operation == "注入":
                    cmd = build_inject_command(
                        session_dir=self.session.get(),
                        baseline_dir=self.baseline.get() or None,
                        second_backup_dir=self.second.get() or None,
                        official_dir=self.official.get() or None,
                        profile=self.profile.get(),
                        live=True, fw_201=True, battery_50=True, hardware_risks=True,
                    )
                else:
                    cmd = build_rollback_command(
                        session_dir=self.session.get(),
                        baseline_dir=self.baseline.get() or None,
                        live=True, fw_201=True, battery_50=True, hardware_risks=True,
                    )
            finally:
                reset()
            if self.dialogs.askyesno(f"最终确认：实机{operation}", prompt,
                                     parent=self.root, default="no", icon="warning"):
                return cmd
            return None

        def confirm():
            self.start(build_live, live_confirmed=True)

        for label, var in zip(CONFIRMATIONS, checks):
            self.ttk.Checkbutton(box, text=label, variable=var, command=refresh).pack(side="left", padx=(0, 12))
        live_btn = self.ttk.Button(box, text=f"执行实机{operation}…", command=confirm, state="disabled")
        live_btn.pack(side="right")
        self.live_controls.append((live_btn, refresh, reset))
        self.session.trace_add("write", reset)
        self.baseline.trace_add("write", reset)

    def session_fields(self, tab):
        self.picker(tab, "会话目录", self.session)
        self.picker(tab, "基线目录（可选）", self.baseline)

    def status(self):
        return _command("status", "--session-dir", _path(self.session.get(), "会话目录"))

    def inject(self, tab):
        self.note(tab, "首次预演请选择独立的会话目录。继续上次任务时，先用原目录查看断点。")
        self.session_fields(tab)
        self.picker(tab, "第二备份（可选）", self.second)
        self.picker(tab, "官方参考（可选）", self.official)
        row = self.row(tab)
        self.ttk.Label(row, text="配置", width=21).pack(side="left")
        self.ttk.Combobox(row, textvariable=self.profile, values=PROFILES, state="readonly",
                          width=26).pack(side="left")
        row = self.row(tab)
        self.action(row, "查看断点", self.status)
        self.action(row, "注入离线演练 / 续跑", lambda: build_inject_command(
            session_dir=self.session.get(), baseline_dir=self.baseline.get() or None,
            second_backup_dir=self.second.get() or None, official_dir=self.official.get() or None,
            profile=self.profile.get()))
        self.checklist(tab, "注入")

    def rollback(self, tab):
        self.note(tab, "回滚预演使用注入页的会话与基线。请先核对断点和备份。")
        self.session_fields(tab)
        row = self.row(tab)
        self.action(row, "查看断点", self.status)
        self.action(row, "回滚与卸载预演", lambda: build_rollback_command(
            session_dir=self.session.get(), baseline_dir=self.baseline.get() or None))
        self.checklist(tab, "回滚")
        self.note(tab, "\n回滚预演不改变机身。核对项包括 stage-rollback、冷启、守卫卸载与原厂 bootin.elf 恢复。")
        self.note(tab, format_cold_reboot_notice())
        self.note(tab, "P0-01 尚未关闭。若启动在守卫生效前中断，无法保证恢复。")

    def workbench(self, tab):
        self.note(tab, "工作台在浏览器中打开本地网页。文件备份助手在独立窗口运行。")
        row = self.row(tab)
        self.action(row, "打开工作台", lambda: _command("workbench", "--open"))
        self.action(row, "文件备份助手", lambda: _command("workbench", "--backup-gui"))
        self.note(tab, "\n这两个入口需要完整发布包中的 workbench 目录。")

    def diagnostics(self, tab):
        self.note(tab, "选择已有会话，导出后请核对压缩包内容再分享。清空日志仅清除窗口中的文字。")
        self.picker(tab, "会话目录", self.session)
        row = self.row(tab)
        self.action(row, "导出脱敏诊断包…", self.export)
        self.ttk.Button(row, text="清空日志", command=self.clear).pack(side="left")

    def export(self):
        session = _path(self.session.get(), "会话目录")
        out = self.files.asksaveasfilename(parent=self.root, title="导出诊断包", defaultextension=".zip",
                                         initialfile="aspect6-diagnostics.zip", filetypes=[("ZIP", "*.zip")])
        if out:
            return build_export_diagnostics_command(session_dir=session, out_zip=out)

    def clear(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    def append(self, text):
        home = str(Path.home())
        for variant in (home, home.replace("\\", "\\\\"), Path.home().as_posix()):
            if variant:
                text = text.replace(variant, "~")
        text = re.sub(
            r"""(?i)(?:[a-z]:)?(?:\\{1,2}|/)+(?:users|home)(?:\\{1,2}|/)+[^\\/\r\n"'`]+""",
            "[家目录已隐藏]",
            text,
        )
        text = re.sub(r"(?i)[0-9a-f]{64}", "[摘要已隐藏]", text)
        text = re.sub(
            r"""(?i)(\b(?:[a-z0-9_]*_)?serial(?:_(?:sha256|pin_prefix|number|id))?["'`]?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|`[^`\r\n]*`|[^\s"',}`;\r\n]+)""",
            r"\1[已隐藏]",
            text,
        )
        self.log.configure(state="normal")
        self.log.insert("end", text)
        self.log.delete("1.0", "end - 2001 lines")
        self.log.see("end")
        self.log.configure(state="disabled")

    def start(self, build, *, live_confirmed: bool = False):
        if self.busy:
            return
        try:
            command = build()
        except ValueError as exc:
            self.dialogs.showerror("请检查输入", str(exc), parent=self.root)
            return
        if not command:
            return
        self.busy = True
        for button in self.actions:
            button.state(["disabled"])
        for button, _, _ in self.live_controls:
            button.state(["disabled"])
        self.state.set(f"正在运行 {command[3]}")
        self.append(f"\n› {command[3]}\n")
        threading.Thread(target=_stream, args=(command, self.messages),
                         kwargs={"live_confirmed": live_confirmed}, daemon=True).start()
        self.root.after(60, self.poll)

    def poll(self):
        lines = []
        for _ in range(100):
            try:
                item = self.messages.get_nowait()
            except queue.Empty:
                break
            if isinstance(item, int):
                self.busy = False
                for button in self.actions:
                    button.state(["!disabled"])
                for _, _, reset in self.live_controls:
                    reset()
                self.state.set("完成" if item == 0 else f"命令失败 · 退出码 {item}")
                lines.append(f"\n{self.state.get()}\n")
                break
            lines.append(item)
        if lines:
            self.append("".join(lines))
        if self.busy:
            self.root.after(60, self.poll)

    def close(self):
        if self.busy:
            self.dialogs.showinfo("正在运行", "请等待当前命令结束后再退出。", parent=self.root)
        else:
            self.root.destroy()


def _tk_available() -> bool:
    return importlib.util.find_spec("tkinter") is not None


def launch_gui() -> int:
    if not _tk_available():
        print("未找到 Tkinter，请使用带 Tk 的 Python 或改用命令行。", file=sys.stderr)
        return 1
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, scrolledtext, ttk
    except (ImportError, OSError) as exc:
        print(f"无法加载 Tk，请改用命令行。{exc}", file=sys.stderr)
        return 1
    try:
        root = tk.Tk()
    except tk.TclError:
        print("无法打开桌面窗口，请检查 Tk 运行库和图形显示环境，或改用命令行。", file=sys.stderr)
        return 1
    _Desktop(root, tk, ttk, filedialog, messagebox, scrolledtext)
    root.mainloop()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--check", action="store_true", help="仅输出 JSON 状态，不打开窗口")
    options.add_argument("--verify-workers", action="store_true", help="只读校验本地工作库，缺失时停止")
    args = parser.parse_args(argv)
    if args.verify_workers:
        try:
            print(json.dumps(_verify_workers()))
        except (ImportError, OSError, ValueError, RuntimeError) as exc:
            print(f"工作库校验失败，{exc}", file=sys.stderr)
            return 1
        return 0
    if args.check:
        print(json.dumps({
            "tk_available": _tk_available(),
            "workflow_script_exists": WORKFLOW_PY.is_file(),
            "live_device_enabled": ASPECT6_LIVE_DEVICE_ENABLED,
            "camera_write_enabled": CAMERA_WRITE_ENABLED,
            "tabs": TABS,
            "platform": sys.platform,
        }, ensure_ascii=sys.stdout.encoding != "utf-8"))
        return 0
    return launch_gui()


if __name__ == "__main__":
    raise SystemExit(main())
