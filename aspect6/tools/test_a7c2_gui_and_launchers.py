"""Offline desktop and launcher checks. Never run an installer or a live command."""
import importlib.util
import itertools
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
from unittest.mock import patch

import pytest

from aspect6.tools import a7c2_gui as gui


ROOT = Path(__file__).resolve().parents[2]
MAC = ROOT / "launchers/macos"
WIN = ROOT / "launchers/windows"
WORKFLOW = str(ROOT / "aspect6/tools/a7c2_workflow.py")
PREFIX = [sys.executable, "-B", WORKFLOW]
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
SESSION = Path("会话 01")
TABS = ["环境与驱动", "一键通用注入（断点续跑）", "一键无损回滚与卸载", "电脑端工作台", "日志与诊断导出"]
DRIVERS = ("054C:0336", "054C:0E8A", "054C:096F", "USBSTOR", "Zadig", "WinUSB", "libusbK")


@pytest.mark.parametrize("encoding", ["utf-8", "ascii"])
def test_check_runs_without_gui_or_device_imports(encoding):
    result = subprocess.run(
        [sys.executable, "-B", "-S", "-X", "importtime", str(ROOT / "aspect6/tools/a7c2_gui.py"), "--check"],
        cwd=ROOT, env={**ENV, "PYTHONPATH": "", "PYTHONIOENCODING": encoding, "DISPLAY": ""}, capture_output=True,
        text=True, encoding="utf-8", timeout=20, check=True,
    )
    modules = re.findall(r"^import time:.*\|\s*([\w.]+)$", result.stderr, re.MULTILINE)
    roots = {module.split(".")[0] for module in modules}
    assert "argparse" in roots
    assert roots.isdisjoint({"usb", "pmca", "libusb_package", "tkinter", "_tkinter", "a7c2_workflow"})
    report = json.loads(result.stdout)
    assert report["tk_available"] is (importlib.util.find_spec("tkinter") is not None)
    assert report["workflow_script_exists"] is True
    assert report["camera_write_enabled"] is report["live_device_enabled"] is False
    assert report["tabs"] == TABS
    assert report["platform"] == sys.platform
    assert gui.ASPECT6_LIVE_DEVICE_ENABLED is gui.CAMERA_WRITE_ENABLED is False


def test_missing_tk_is_reported_without_opening_a_window(capsys):
    with patch.object(importlib.util, "find_spec", return_value=None):
        assert gui.main(["--check"]) == 0
        assert json.loads(capsys.readouterr().out)["tk_available"] is False
        assert gui.launch_gui() != 0
        assert "Tk" in capsys.readouterr().err


@pytest.mark.parametrize("values", list(itertools.product([False, True], repeat=3)))
def test_confirmations(values):
    if all(values):
        assert gui.validate_live_checkboxes(*values) is None
        return
    with pytest.raises(ValueError) as exc:
        gui.validate_live_checkboxes(*values)
    for label, checked in zip(("2.01", "50%", "硬件风险"), values):
        assert (label in str(exc.value)) == (not checked)


@pytest.mark.parametrize("truthy", [1, "True", object()])
def test_confirmation_requires_literal_true(truthy):
    with pytest.raises(ValueError, match="2.01"):
        gui.validate_live_checkboxes(truthy, True, True)


def test_offline_inject_and_rollback():
    assert gui.build_inject_command(session_dir=SESSION) == [
        *PREFIX, "inject", "--session-dir", str(SESSION), "--profile", "auto",
    ]
    assert gui.build_inject_command(
        session_dir=SESSION, baseline_dir="备份 一", second_backup_dir="副本", official_dir="参考",
        profile="custom_201", python_exe="python path", fw_201=True, battery_50=True, hardware_risks=True,
    ) == [
        "python path", "-B", WORKFLOW, "inject", "--session-dir", str(SESSION),
        "--baseline-dir", "备份 一", "--second-backup-dir", "副本", "--official-dir", "参考",
        "--profile", "custom_201",
    ]
    assert gui.build_rollback_command(session_dir=SESSION, baseline_dir="备份 一") == [
        *PREFIX, "rollback", "--session-dir", str(SESSION), "--baseline-dir", "备份 一",
    ]
    assert gui.build_rollback_command(session_dir=SESSION, python_exe="py") == [
        "py", "-B", WORKFLOW, "rollback", "--session-dir", str(SESSION),
    ]


@pytest.mark.parametrize("builder", [gui.build_inject_command, gui.build_rollback_command])
def test_live_commands_require_all_confirmations(builder):
    with pytest.raises(ValueError, match="50%"):
        builder(session_dir=SESSION, live=True, fw_201=True, hardware_risks=True)
    with pytest.raises(ValueError):
        builder(session_dir=SESSION, live="True", fw_201=True, battery_50=True, hardware_risks=True)
    cmd = builder(session_dir=SESSION, live=True, fw_201=True, battery_50=True, hardware_risks=True)
    expected = [
        "--live", "--confirm-battery-over-50", "--confirm-firmware", "2.01",
        "--i-understand-hardware-risks",
    ]
    start = cmd.index("--live")
    assert cmd[start:start + len(expected)] == expected


def test_usb_check_and_export_arguments():
    assert gui.build_usb_check_command() == [
        *PREFIX, "usb-check", "--rounds", "3", "--max-read-seconds", "20.0",
    ]
    # Inspect the argument list only. Do not execute it.
    assert gui.build_usb_check_command(live=True, rounds=2, max_read_seconds=2.5, python_exe="py") == [
        "py", "-B", WORKFLOW, "usb-check", "--rounds", "2", "--max-read-seconds", "2.5", "--live",
    ]
    assert gui.build_export_diagnostics_command(session_dir=SESSION, out_zip=Path("日志 01.zip")) == [
        *PREFIX, "export-diagnostics", "--session-dir", str(SESSION), "--out-zip", "日志 01.zip",
    ]


@pytest.mark.parametrize("options", [
    {"rounds": True}, {"rounds": 0}, {"rounds": 1}, {"rounds": 1.5}, {"max_read_seconds": -1},
    {"max_read_seconds": float("nan")}, {"max_read_seconds": float("inf")}, {"live": "False"},
])
def test_invalid_usb_options(options):
    with pytest.raises(ValueError):
        gui.build_usb_check_command(**options)


def test_invalid_arguments():
    for path in ("", "  ", None, "--live", "a\0b", "a\nb"):
        with pytest.raises(ValueError):
            gui.build_inject_command(session_dir=path)
    with pytest.raises(ValueError):
        gui.build_inject_command(session_dir=SESSION, profile="invalid")
    with pytest.raises(ValueError):
        gui.build_rollback_command(session_dir=SESSION, baseline_dir="--live")
    with pytest.raises(ValueError):
        gui.build_export_diagnostics_command(session_dir=SESSION, out_zip="report.txt")


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
def test_cold_reboot_notice(platform):
    notice = gui.format_cold_reboot_notice(platform)
    assert all(word in notice for word in ("拔 USB", "关机", "拔电池", "至少 60 秒", "冷启"))
    assert ("054C:096F" in notice) == (platform == "win32")
    if platform == sys.platform:
        assert gui.format_cold_reboot_notice() == notice


def test_subprocess_output_and_isolated_env(monkeypatch):
    key = "A7C2_UNLOCK_UNIVERSAL_LIVE"
    monkeypatch.setenv(key, "inherited")
    monkeypatch.setenv("A7C2_PINNED_SERIAL_SHA256", "unset-for-gui")
    messages = queue.Queue()
    with patch.object(subprocess, "Popen") as popen:
        proc = popen.return_value.__enter__.return_value
        proc.stdout = iter(["line 1\n", "line 2\n"])
        proc.wait.return_value = 17
        gui._stream([*PREFIX, "doctor"], messages)
    assert popen.call_args.args[0] == [*PREFIX, "doctor"]
    kwargs = popen.call_args.kwargs
    assert not kwargs.get("shell") and kwargs["stderr"] == subprocess.STDOUT
    env = kwargs["env"]
    assert env["PYTHONDONTWRITEBYTECODE"] == env["PYTHONUNBUFFERED"] == "1"
    assert key not in env and os.environ[key] == "inherited"
    assert "A7C2_PINNED_SERIAL_SHA256" not in env
    assert [messages.get_nowait() for _ in range(3)] == ["line 1\n", "line 2\n", 17]


def test_process_start_failure_returns_a_terminal_event():
    messages = queue.Queue()
    with patch.object(subprocess, "Popen", side_effect=OSError("start failed")):
        gui._stream([*PREFIX, "doctor"], messages)
    assert "start failed" in messages.get_nowait()
    assert messages.get_nowait() != 0


def test_verify_workers_refuses_rebuild():
    def would_rebuild(*, runner):
        runner([], {})

    with patch("aspect6.tools.universal_injector.prepare_workers", side_effect=would_rebuild):
        with pytest.raises(RuntimeError, match="未执行重建"):
            gui._verify_workers()


def test_stream_unlocks_live_env_only_with_explicit_double_opt_in(monkeypatch):
    monkeypatch.delenv("A7C2_UNLOCK_UNIVERSAL_LIVE", raising=False)
    monkeypatch.setenv("A7C2_PINNED_SERIAL_SHA256", "a" * 64)
    messages = queue.Queue()
    with patch.object(subprocess, "Popen") as popen:
        proc = popen.return_value.__enter__.return_value
        proc.stdout = iter([])
        proc.wait.return_value = 0
        # Even live_confirmed=True cannot unlock doctor or offline inject
        gui._stream([*PREFIX, "doctor"], messages, live_confirmed=True)
        assert "A7C2_UNLOCK_UNIVERSAL_LIVE" not in popen.call_args.kwargs["env"]
        assert "A7C2_PINNED_SERIAL_SHA256" not in popen.call_args.kwargs["env"]
        gui._stream([*PREFIX, "inject", "--session-dir", "s"], messages, live_confirmed=True)
        assert "A7C2_UNLOCK_UNIVERSAL_LIVE" not in popen.call_args.kwargs["env"]
        assert "A7C2_PINNED_SERIAL_SHA256" not in popen.call_args.kwargs["env"]
        # Live inject without --i-understand-hardware-risks stays locked
        gui._stream([*PREFIX, "inject", "--session-dir", "s", "--live"], messages, live_confirmed=True)
        assert "A7C2_UNLOCK_UNIVERSAL_LIVE" not in popen.call_args.kwargs["env"]
        # Live inject WITH live_confirmed=True and --i-understand-hardware-risks forwards unlock + pin
        cmd = gui.build_inject_command(session_dir="s", live=True, fw_201=True,
                                       battery_50=True, hardware_risks=True)
        gui._stream(cmd, messages, live_confirmed=False)
        assert "A7C2_UNLOCK_UNIVERSAL_LIVE" not in popen.call_args.kwargs["env"]
        gui._stream(cmd, messages, live_confirmed=True)
        env = popen.call_args.kwargs["env"]
        assert env["A7C2_UNLOCK_UNIVERSAL_LIVE"] == "1"
        assert env["A7C2_PINNED_SERIAL_SHA256"] == "a" * 64


def test_gui_append_masks_escaped_homes_and_serial_fields():
    class Sink:
        def __init__(self):
            self.parts = []
        def configure(self, **_):
            pass
        def insert(self, _, text):
            self.parts.append(text)
        def delete(self, *_):
            pass
        def see(self, _):
            pass

    desk = object.__new__(gui._Desktop)
    desk.log = Sink()
    win_home = "C:" + "\\\\" + "Users" + "\\\\" + "demo owner" + "\\\\" + "file.json"
    sample = win_home + '\nserial_pin_prefix=xyz.987\n`serial_number`: `DEMO/SN-42`\nserial="SN,PART;TAIL"\n'
    desk.append(sample)
    out = "".join(desk.log.parts)
    assert "demo owner" not in out
    assert "xyz.987" not in out
    assert "DEMO/SN-42" not in out
    assert "TAIL" not in out


def test_gui_offline_completion_resets_live_controls():
    class FakeVar:
        def __init__(self, value=False):
            self.value = value
        def get(self):
            return self.value
        def set(self, value):
            self.value = value

    class FakeBtn:
        def __init__(self):
            self.disabled = True
        def state(self, states):
            self.disabled = "disabled" in states

    class FakeMessages:
        def get_nowait(self):
            return 0

    desk = object.__new__(gui._Desktop)
    desk.busy = True
    desk.actions = [FakeBtn()]
    desk.state = FakeVar("running")
    desk.messages = FakeMessages()
    desk.root = object()
    desk.append = lambda *_: None
    check = FakeVar(True)
    btn = FakeBtn()
    btn.disabled = False
    def refresh():
        btn.state(["!disabled" if (not desk.busy and check.get()) else "disabled"])
    def reset():
        check.set(False)
        refresh()
    desk.live_controls = [(btn, refresh, reset)]
    desk.poll()
    assert desk.busy is False
    assert desk.actions[0].disabled is False
    assert check.get() is False and btn.disabled is True


def test_existing_workers_only():
    required = (
        "guard/gate1/build/gate1_probe.so",
        "guard/m3/build/m3_guard_worker.so",
        "aspect6/applier/build/aspect6_apply_worker.so",
    )
    if not all((ROOT / rel).is_file() for rel in required):
        pytest.skip("local built workers not present in source-only checkout")
    result = subprocess.run(
        [sys.executable, "-B", str(ROOT / "aspect6/tools/a7c2_gui.py"), "--verify-workers"],
        cwd=ROOT, env=ENV, capture_output=True, encoding="utf-8", timeout=20, check=True,
    )
    assert json.loads(result.stdout) == {"status": "WORKERS_VERIFIED", "verified": 3, "usb_enumerated": False}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions and Bash")
def test_macos_scripts():
    for script in [*MAC.glob("*.sh"), *MAC.glob("*.command")]:
        assert os.access(script, os.X_OK)
        subprocess.run(["bash", "-n", str(script)], env=ENV, check=True)
    installer = (MAC / "install-deps-macos.sh").read_text(encoding="utf-8")
    assert "--with-pmca" in installer and "git clone" in installer
    assert ".vendor/Sony-PMCA-RE" in installer
    prepare = '"$VENV_PY" -B "$REPO_ROOT/aspect6/tools/a7c2_workflow.py" prepare-workers'
    assert installer.index("-m pip install") < installer.index("--verify-workers") < installer.index(prepare)
    launcher = (MAC / "a7c2-workflow.sh").read_text(encoding="utf-8")
    assert all(term in launcher for term in ("sudo", "Photos", "Image Capture"))
    menu = subprocess.run([MAC / "a7c2-workflow.command"], input="0\n", text=True,
                          capture_output=True, env=ENV, check=True, timeout=15)
    assert "图形界面" in menu.stdout and "断点续跑" in menu.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX launcher")
def test_macos_offline_menu_routes():
    env = {**ENV, "PATH": str(Path(sys.executable).parent) + os.pathsep + ENV["PATH"]}
    menu = subprocess.run(
        [MAC / "a7c2-workflow.command"], input="2\n4\n5\n未建会话 02\n2\n0\n",
        cwd=ROOT, env=env, capture_output=True, encoding="utf-8", timeout=30, check=True,
    )
    assert not menu.stderr
    assert "USB 枚举 = False" in menu.stdout
    assert all(f'"status": "{state}"' in menu.stdout for state in ("DRY_RUN", "not_started"))
    assert '"usb_enumerated": true' not in menu.stdout


def test_windows_files():
    for file in [*WIN.glob("*.ps1"), *WIN.glob("*.bat")]:
        raw = file.read_bytes()
        assert raw.endswith(b"\r\n") and not re.search(rb"(?<!\r)\n|\r(?!\n)", raw)
        source = raw.decode("utf-8-sig")
        if file.suffix == ".bat":
            assert "chcp 65001" in source and "-ExecutionPolicy Bypass" in source
            assert all(line.count('"') % 2 == 0 for line in source.splitlines())
            continue
        assert raw.startswith(b"\xef\xbb\xbf")
        assert all(term in source for term in DRIVERS)
        depth = 0
        for line in source.splitlines():
            code = re.sub(r"""'(?:''|[^'])*'|"(?:[^\x60"]|\x60.)*"|#.*""", "", line)
            assert not any(quote in code for quote in ("'", '"')), line
            for brace in re.findall("[{}]", code):
                depth += 1 if brace == "{" else -1
                assert depth >= 0
        assert depth == 0
    installer = (WIN / "install-deps-windows.ps1").read_text(encoding="utf-8-sig")
    assert "-WithPmca" in installer and "git clone" in installer
    assert ".vendor\\Sony-PMCA-RE" in installer and "libusb-1.0.dll" in installer
    assert installer.index("libusb-1.0.dll") < installer.index("--verify-workers")
    assert installer.index("--verify-workers") < installer.index("& $Python -B $Workflow prepare-workers")


@pytest.mark.parametrize("script", [MAC / "a7c2-workflow.sh", WIN / "a7c2-workflow.ps1"])
def test_launcher_contract(script):
    source = script.read_text(encoding="utf-8-sig")
    for term in ("-B", "PYTHONDONTWRITEBYTECODE", "a7c2_workflow.py", "gui", "doctor",
                 "prepare-workers", "usb-check", "inject", "status", "rollback", "export-diagnostics",
                 "workbench", "--open", "--backup-gui"):
        assert term in source


def test_guides_and_privacy():
    for guide in (MAC / "README-macOS.md", WIN / "README-Windows.md"):
        source = guide.read_text(encoding="utf-8")
        for term in (*DRIVERS, "P0-01", "60 秒", "gui", "inject", "rollback", "export-diagnostics"):
            assert term in source
    for file in [Path(gui.__file__), Path(__file__), *MAC.glob("*"), *WIN.glob("*")]:
        if not file.is_file():
            continue
        source = file.read_text(encoding="utf-8-sig")
        assert not re.search(r"[/\\](?:users|home|local_home)[/\\\s]", source, re.I), file.name
        assert "mark" + "donish" not in source.lower()
        assert not re.search(r"[0-9a-f]{8,}", source, re.I), file.name
        assert not re.search(r"(?i)(?:password|secret|api[_-]?key|access_token)\s*=\s*\S", source)
