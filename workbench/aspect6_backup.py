#!/usr/bin/env python3
"""Aspect6 · regular-file backup and recovery. No device access or network.

Run with python3 -IB aspect6_backup.py for the desktop UI, or add --help.
Only use trusted, idle local folders. Keep the fingerprint separately.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import unicodedata

MAX_ENTRIES = 100_000
CHUNK = 1024 * 1024
MANIFEST = "manifest.json"
RECEIPT = "VERIFIED.sha256"
PENDING = "INCOMPLETE"
SKIP_AT_ROOT = {".spotlight-v100", ".fseventsd", ".trashes", ".temporaryitems",
                "system volume information", "$recycle.bin"}
BAD_TYPE = "发现链接、跨卷目录、特殊文件或不受支持的路径。未完成核验。"
CHANGED = "读取期间目录或文件发生变化。请停止同步和编辑，再用稳定的来源重新备份。"
BAD_COPY = "缺少完整回执，或文件、目录、清单与回执不符。保留原件，改查另一份副本。"
LIMITS = "只处理可读文件，不包含机内系统镜像，不会回写相机。文件校验不能证明机身可恢复。"


class BackupError(Exception):
    """Expected failure, described without exposing names or paths."""


@dataclass(frozen=True)
class Result:
    path: Path
    fingerprint: str
    count: int
    total: int
    skipped: int


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns, info.st_nlink)


def check_kind(info, directory, volume=None):
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise BackupError(BAD_TYPE)
    if volume is not None and info.st_dev != volume:
        raise BackupError(BAD_TYPE)
    if directory and not stat.S_ISDIR(info.st_mode):
        raise BackupError(BAD_TYPE)
    if not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise BackupError(BAD_TYPE)


def local_folder(value, *, output=False):
    raw = os.fspath(value)
    if not raw.strip() or raw.startswith(("//", "\\\\")) or ".." in Path(raw).parts:
        raise BackupError("请明确选择已存在的本地文件夹，不使用网络路径或上级跳转。")
    folder = Path(raw).expanduser().absolute()
    for parent in [*reversed(folder.parents), folder]:
        check_kind(parent.lstat(), True)
    folder = folder.resolve(strict=True)
    if folder == Path(folder.anchor) and (output or not (folder / "DCIM").is_dir()):
        raise BackupError("请选具体的文件夹作为来源或保存位置。")
    if folder == Path.home().resolve():
        raise BackupError("请用单独的资料文件夹，不选择整个用户主目录。")
    if output:
        for parent in (folder, *folder.parents):
            if any((parent / mark).exists() for mark in ("DCIM", ".git", RECEIPT, PENDING)):
                raise BackupError("目标疑似原卡、Git 仓库或备份。请选择电脑上的独立目录。")
            if parent.is_mount():
                break
    return folder


def require_separate(paths):
    for n, left in enumerate(paths):
        for right in paths[n + 1:]:
            if (any(left.samefile(p) for p in (right, *right.parents)) or
                    any(right.samefile(p) for p in left.parents)):
                raise BackupError("来源与各保存目录必须分开，不能相同或互相包含。")


def volume_note(first, second=None):
    if second is None:
        return "本次仅核验一份。建议在另一块物理盘保留第二份。"
    if first.stat().st_dev == second.stat().st_dev:
        return "两份在同一卷，不能防止整盘故障。请另存到独立物理盘。"
    return "两份位于不同卷。请自行确认它们属于不同的物理盘。"


def portable_name(name):
    value = unicodedata.normalize("NFC", name)
    if (re.search(r'[\x00-\x1f\x7f<>:"/\\|?*\ud800-\udfff]', value)
            or value.endswith((" ", "."))
            or re.fullmatch(r"(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])",
                            value.split(".")[0].rstrip())):
        raise BackupError(BAD_TYPE)
    return value


@dataclass
class Catalog:
    root: Path
    root_id: tuple
    entries: dict
    skipped: int = 0
    count: int = 0
    total: int = 0

    def unchanged(self):
        now = scan(self.root)
        if self.root_id != now.root_id or self.entries.keys() != now.entries.keys():
            raise BackupError(CHANGED)
        if any(stamp(item[1]) != stamp(now.entries[k][1]) for k, item in self.entries.items()):
            raise BackupError(CHANGED)


def scan(root):
    base = root.lstat()
    check_kind(base, True)
    catalog = Catalog(root, (base.st_dev, base.st_ino), {})
    pending = [(root, "", base)]
    seen = set()
    while pending:
        folder, prefix, expected = pending.pop()
        if stamp(folder.lstat()) != stamp(expected):
            raise BackupError(CHANGED)
        with os.scandir(folder) as items:
            for item in items:
                if item.name == ".DS_Store" or (not prefix and item.name.casefold() in SKIP_AT_ROOT):
                    catalog.skipped += 1
                    continue
                key = prefix + portable_name(item.name)
                if len(seen) >= MAX_ENTRIES or len(key.encode()) > 1024 or key.count("/") > 64:
                    raise BackupError("目录过大或路径过长。请分成较小的独立文件夹。")
                if key.casefold() in seen:
                    raise BackupError("存在仅大小写或字符编码不同的重名项。请先整理来源。")
                seen.add(key.casefold())
                info = item.stat(follow_symlinks=False)
                directory = stat.S_ISDIR(info.st_mode)
                check_kind(info, directory, base.st_dev)
                path = Path(item.path)
                catalog.entries[key] = (path, info)
                if directory:
                    pending.append((path, key + "/", info))
                else:
                    catalog.count += 1
                    catalog.total += info.st_size
    if not catalog.total:
        raise BackupError("没有找到非空普通文件。请核实选中的资料目录。")
    return catalog


def reader(path, info):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    handle = os.fdopen(os.open(path, flags), "rb")
    if stamp(os.fstat(handle.fileno())) != stamp(info):
        handle.close()
        raise BackupError(CHANGED)
    return handle


def writer(path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb")


def sync(handle):
    handle.flush()
    os.fsync(handle.fileno())


def stream(path, meta, dest):
    digest = hashlib.sha256()
    with ExitStack() as opened:
        src = opened.enter_context(reader(path, meta))
        out = opened.enter_context(writer(dest)) if dest else None
        remaining = meta.st_size
        while remaining:
            data = src.read(min(CHUNK, remaining))
            if not data:
                raise BackupError(CHANGED)
            digest.update(data)
            if out:
                out.write(data)
            remaining -= len(data)
        if src.read(1) or stamp(os.fstat(src.fileno())) != stamp(meta):
            raise BackupError(CHANGED)
        if out:
            sync(out)
    return digest.hexdigest()


def inventory(catalog, dest=None, progress=None, stage="校验"):
    # Build the list from the actual directory. Never open a path supplied by a manifest.
    records = []
    done = 0
    if progress:
        progress(stage, 0, catalog.count)
    for key in sorted(catalog.entries):
        src, info = catalog.entries[key]
        # Use normalized names only for comparisons. Preserve the source spelling.
        target = dest / src.relative_to(catalog.root) if dest else None
        if stat.S_ISDIR(info.st_mode):
            if target:
                target.mkdir(mode=0o700)
            records.append([key + "/"])
        else:
            digest = stream(src, info, target)
            records.append([key, info.st_size, digest])
            done += 1
            if progress and (done % 25 == 0 or done == catalog.count):
                progress(stage, done, catalog.count)
    catalog.unchanged()
    data = {"format": "aspect6-local-files-1", "camera_image": False, "entries": records}
    return (json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def matches(path, expected, volume):
    if not path.exists():
        raise BackupError(BAD_COPY)
    info = path.lstat()
    check_kind(info, False, volume)
    if info.st_size != len(expected):
        raise BackupError(BAD_COPY)
    with reader(path, info) as f:
        if f.read(len(expected) + 1) != expected:
            raise BackupError(BAD_COPY)


def write_checked(path, data):
    with writer(path) as file:
        file.write(data)
        sync(file)
    matches(path, data, path.parent.stat().st_dev)


def summarize(folder, catalog, manifest):
    return Result(folder, hashlib.sha256(manifest).hexdigest(),
                  catalog.count, catalog.total, catalog.skipped)


def verify(folder, expected=None, progress=None):
    if expected is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", expected.strip()):
        raise BackupError("另存指纹必须是 64 位十六进制字符。请核对原记录。")
    root = local_folder(folder)
    allowed = {"files", MANIFEST, RECEIPT, ".DS_Store"}
    if {p.name for p in root.iterdir()} - allowed or not (root / RECEIPT).is_file():
        raise BackupError(BAD_COPY)
    volume = root.stat().st_dev
    check_kind((root / "files").lstat(), True, volume)
    catalog = scan(root / "files")
    manifest = inventory(catalog, progress=progress)
    result = summarize(root, catalog, manifest)
    matches(root / MANIFEST, manifest, volume)
    matches(root / RECEIPT, (result.fingerprint + "\n").encode(), volume)
    if expected is not None and expected.strip().lower() != result.fingerprint:
        raise BackupError("与另存的指纹不符。不能确认这是预期副本，请勿取回。")
    return result


def check_space(catalog, destinations):
    needed = {}
    for path in destinations:
        volume = path.stat().st_dev
        needed[volume] = needed.get(volume, 0) + catalog.total + 8192 * len(catalog.entries)
        if shutil.disk_usage(path).free < needed[volume] + CHUNK:
            raise BackupError("可用空间不足，未开始复制。请更换保存位置。")


def copy_checked(catalog, parent, stage, progress, expected=None, kind="backup"):
    prefix = datetime.now().strftime("A7C2-" + kind + "-%Y%m%d-%H%M%S-")
    root = Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    pending = root / PENDING
    write_checked(pending, b"Unfinished copy. Do not restore.\n")
    data = root / "files"
    data.mkdir(mode=0o700)
    manifest = inventory(catalog, data, progress, stage)
    result = summarize(root, catalog, manifest)
    if expected and result.fingerprint != expected:
        raise BackupError(BAD_COPY)
    if inventory(scan(data), progress=progress, stage="逐项回读") != manifest:
        raise BackupError(BAD_COPY)
    catalog.unchanged()
    write_checked(root / MANIFEST, manifest)
    write_checked(root / RECEIPT, (result.fingerprint + "\n").encode())
    pending.unlink()
    return result


def backup(source, primary, mirror=None, progress=None):
    src = local_folder(source)
    if ((src / RECEIPT).exists() or (src / PENDING).exists()
            or ((src / MANIFEST).exists() and (src / "files").exists())):
        raise BackupError("请选择原始文件夹。已有备份请直接校验或取回。")
    targets = [local_folder(primary, output=True)]
    if mirror is not None:
        targets.append(local_folder(mirror, output=True))
    require_separate([src, *targets])
    catalog = scan(src)
    check_space(catalog, targets)
    results = []
    for n, parent in enumerate(targets):
        expected = results[0].fingerprint if results else None
        result = copy_checked(catalog, parent, "复制至 " + "AB"[n], progress, expected)
        results.append(result)
    return results


def restore(folder, target, expected=None, progress=None):
    src, dest = local_folder(folder), local_folder(target, output=True)
    require_separate([src, dest])
    checked = verify(src, expected, progress)
    catalog = scan(src / "files")
    check_space(catalog, [dest])
    return copy_checked(catalog, dest, "取回文件", progress, checked.fingerprint, "recovered")


def describe(action, results):
    main = results[0]
    lines = [f"{action}完成　{main.count} 个文件，共 {main.total:,} 字节。"]
    if action == "文件备份":
        lines.append(volume_note(main.path, results[1].path if len(results) == 2 else None))
    if action != "文件校验":
        lines.extend("新目录　" + r.path.name for r in results)
    if main.skipped:
        lines.append(f"已略过 {main.skipped} 个系统管理项，详见 BACKUP.md。")
    lines.append("文件指纹　" + main.fingerprint)
    lines.append("请将指纹另存到私人记录。即使一致，也没有验证机身能否启动或恢复。")
    return "\n".join(lines)


def execute(command, source, target="", mirror=None, expected=None, progress=None):
    if command == "backup":
        results = backup(source, target, mirror, progress)
        return results[0], describe("文件备份", results)
    if command == "verify":
        result = verify(source, expected, progress)
        text = describe("文件校验", [result])
    elif command == "restore":
        result = restore(source, target, expected, progress)
        text = describe("文件取回", [result])
    else:
        raise BackupError("未知操作。")
    if expected is None:
        text += "\n未提供另存的指纹，未核实副本来源。"
    return result, text


def error_text(error):
    reason = str(error) if isinstance(error, BackupError) else "无法完成文件操作，请检查介质、路径、权限和空间。"
    return ("未完成　" + reason + "\n请保留来源。没有完整回执的目录不能用于取回。"
            "\n若 B 失败，请单独核验 A，勿把旧副本当成本次结果。")


class Desktop:
    """Optional Tk UI. All prompts and widget updates stay on the UI thread."""

    def __init__(self, root, tk, ttk):
        self.root = root
        self.busy = False
        self.inputs = {}
        self.buttons = []
        root.title("Aspect6 · A7C II 文件备份与取回")
        root.protocol("WM_DELETE_WINDOW", self.close)
        panel = ttk.Frame(root, padding=18)
        panel.pack(fill="both", expand=True)
        panel.columnconfigure(1, weight=1)
        ttk.Label(panel, text="A7C II   /   本地文件保护", font=("TkDefaultFont", 17, "bold")
                  ).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(panel, text=LIMITS, wraplength=700).grid(
            row=1, column=0, columnspan=3, sticky="w", pady=(6, 12))
        self.group(panel, ttk, 2, "1   留存原件　·　先在正常机身导出设置，卡片停止读写后用读卡器读取。")
        self.field(panel, tk, ttk, 3, "source", "来源文件夹")
        self.field(panel, tk, ttk, 4, "primary", "保存位置 A")
        self.field(panel, tk, ttk, 5, "mirror", "另一块盘 B（可选）")
        self.action(panel, ttk, 6, "备份并校验", "backup")
        self.group(panel, ttk, 7, "2   核对与演练　·　选择备份根目录。取回时只在电脑新建文件夹，请勿选择相机卡。")
        self.field(panel, tk, ttk, 8, "saved", "已有备份")
        self.field(panel, tk, ttk, 9, "expected", "另存指纹（可选）")
        self.field(panel, tk, ttk, 10, "target", "取回到电脑")
        for key in ("source", "primary", "mirror"):
            self.inputs[key].trace_add("write", self.clear_saved)
        self.action(panel, ttk, 11, "仅校验", "verify", 0)
        self.action(panel, ttk, 11, "一键取回文件", "restore")
        self.bar = ttk.Progressbar(panel, maximum=100)
        self.bar.grid(row=12, column=0, columnspan=3, sticky="ew", pady=(8, 5))
        self.log = tk.Text(panel, height=8, width=79, wrap="word", padx=8, pady=6,
                           font="TkDefaultFont", relief="flat", borderwidth=1)
        self.log.grid(row=13, column=0, columnspan=3, sticky="nsew")
        panel.rowconfigure(13, weight=1)
        self.show("请选择你信任的普通文件夹。备份不加密，请不要存入公共网盘或仓库。\n"
                  "设置导出、覆盖范围和异常处置见随包的 BACKUP.md。机身异常时先停测。")

    @staticmethod
    def group(panel, ttk, row, text):
        ttk.Label(panel, text=text, wraplength=700).grid(
            row=row, column=0, columnspan=3, sticky="w", pady=(9, 4))

    def field(self, parent, tk, ttk, row, key, label):
        field = tk.StringVar(master=self.root)
        self.inputs[key] = field
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w")
        entry = ttk.Entry(parent, textvariable=field, width=48)
        entry.grid(row=row, column=1, sticky="ew", padx=7, pady=2)
        self.buttons.append(entry)
        if key != "expected":
            button = ttk.Button(parent, text="选择…", command=lambda: self.select(key, label))
            button.grid(row=row, column=2)
            self.buttons.append(button)

    def select(self, key, label):
        from tkinter.filedialog import askdirectory
        choice = askdirectory(parent=self.root, title=label, mustexist=True)
        if choice:
            self.inputs[key].set(choice)
            if key == "saved":
                self.inputs["expected"].set("")

    def action(self, parent, ttk, row, text, command, column=1):
        button = ttk.Button(parent, text=text, command=lambda: self.start(command))
        button.grid(row=row, column=column, pady=5, sticky="w")
        self.buttons.append(button)

    def show(self, text):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.insert("end", text)
        self.log.configure(state="disabled")

    def set_busy(self, busy):
        self.busy = busy
        for button in self.buttons:
            button.configure(state="disabled" if busy else "normal")

    def clear_saved(self, *_):
        self.inputs["saved"].set("")
        self.inputs["expected"].set("")

    def start(self, command):
        import queue
        import threading

        if self.busy:
            return
        values = {k: v.get() for k, v in self.inputs.items()}
        if command == "backup":
            self.clear_saved()
            args = (command, values["source"], values["primary"], values["mirror"] or None, None)
        else:
            args = (command, values["saved"], values["target"], None, values["expected"] or None)
        events = queue.SimpleQueue()

        def progress(stage, index, total):
            events.put(("progress", stage, index, total))

        def run():
            try:
                result, text = execute(*args, progress=progress)
                events.put(("ok", text, result))
            except Exception as error:
                events.put(("fail", error_text(error)))

        self.set_busy(True)
        self.bar["value"] = 0
        self.show("正在核对来源与空间。请保持介质连接，不要改动文件。")
        threading.Thread(target=run, daemon=False).start()
        self.root.after(60, self.poll, events, command)

    def poll(self, events, command):
        import queue

        while True:
            try:
                event = events.get_nowait()
            except queue.Empty:
                self.root.after(60, self.poll, events, command)
                return
            if event[0] == "progress":
                self.bar["value"] = 100 * event[2] / event[3]
                self.show(f"{event[1]}　{event[2]} / {event[3]}　请保持存储介质连接。")
                continue
            self.set_busy(False)
            self.bar["value"] = 100 if event[0] == "ok" else 0
            if event[0] == "ok" and command == "backup":
                self.inputs["saved"].set(str(event[2].path))
                self.inputs["expected"].set(event[2].fingerprint)
            self.show(event[1])
            return

    def close(self):
        if self.busy:
            self.show("文件操作仍在进行，请等待回读结束后再关闭。")
        else:
            self.root.destroy()


def desktop():
    try:
        import tkinter as tk
        from tkinter import ttk
    except ImportError as error:
        raise BackupError("此 Python 未包含 Tk，请使用 --help 中的命令行方式。") from error
    try:
        root = tk.Tk()
    except tk.TclError as error:
        raise BackupError("没有可用桌面。请改用 --help 中的命令行方式。") from error
    Desktop(root, tk, ttk)
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(description=LIMITS + " 不带参数打开图形界面。")
    commands = parser.add_subparsers(dest="command")
    for name, label in (("backup", "备份目录"), ("verify", "校验备份"), ("restore", "在电脑新目录取回")):
        sub = commands.add_parser(name, help=label)
        sub.add_argument("source", help="原始目录" if name == "backup" else "已有备份根目录")
        if name != "verify":
            sub.add_argument("target", help="电脑上已有的独立保存目录")
        if name == "backup":
            sub.add_argument("--mirror", help="第二份保存目录，建议使用独立物理盘")
        else:
            sub.add_argument("--expected", help="你另存的 64 位十六进制文件指纹")
    args = parser.parse_args()
    try:
        if args.command is None:
            desktop()
        else:
            _, text = execute(**vars(args))
            print(text)
            print(LIMITS)
    except (BackupError, OSError, UnicodeError, ValueError) as error:
        print(error_text(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("已中断。请保留原件，重新校验后再使用副本。", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
