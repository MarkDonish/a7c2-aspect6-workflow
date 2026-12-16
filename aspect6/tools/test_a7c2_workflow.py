"""Offline integration checks for the A7C II launchers. Never start a live gate."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "aspect6/tools/a7c2_workflow.py"
MAC = ROOT / "launchers/macos"
WIN = ROOT / "launchers/windows"
STOCK = "backups/stock_201_20261028/original"
PACKAGES = {"PIL", "unicorn", "capstone", "elftools", "pytest", "ziglang"}
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}


def run_cli(*args, passive=False, expected=0):
    # The import trace also covers the actual Gate 1 subprocess via its environment.
    env = ENV.copy()
    flags = []
    if passive:
        env.update(PYTHONPROFILEIMPORTTIME="1", PYTHONPATH="")
        flags = ["-S"]  # no site-packages in the entry point
    result = subprocess.run(
        [sys.executable, "-B", *flags, str(CLI), *args], cwd=ROOT, env=env,
        capture_output=True, text=True, encoding="utf-8", timeout=300,
    )
    assert result.returncode == expected, result.stderr[-1200:]
    if passive:
        imports = re.findall(r"^import time:.*\|\s*([\w.]+)$", result.stderr, re.MULTILINE)
        roots = {name.partition(".")[0] for name in imports}
        assert "argparse" in roots
        assert not roots.intersection({"usb", "pmca", "libusb_package"} | PACKAGES)
        if args[0] == "backup":
            assert "usb_transport" in roots  # confirm the child was traced too
    return result.stdout


def test_help_without_site_packages():
    output = run_cli("--help", passive=True)
    for name in ("doctor", "backup", "preflight", "build", "guard", "apply", "workbench"):
        assert name in output


@pytest.mark.parametrize("platform", ["darwin", "win32", "linux"])
def test_doctor_without_site_packages(platform):
    report = json.loads(run_cli("doctor", "--json", "--platform", platform, passive=True))
    assert report["platform"] == platform
    assert report["usb_enumerated"] is report["camera_write_enabled"] is False
    assert report["live_device_enabled"] is False
    assert PACKAGES <= report["build_packages"].keys()
    assert all(isinstance(value, bool) for value in report["build_packages"].values())
    assert report["driver_guidance"]
    if platform == "win32":
        for term in ("054C:0336", "054C:0E8A", "USBSTOR", "Zadig", "WinUSB", "libusbK"):
            assert term in report["driver_guidance"]


def test_doctor_installed_packages():
    report = json.loads(run_cli("doctor", "--json"))
    assert report["build_packages"] == {
        name: importlib.util.find_spec(name) is not None for name in PACKAGES
    }


def test_backup_defaults_to_offline():
    output = run_cli("backup", passive=True)
    assert "Dry-Run" in output and "CAMERA_WRITE_ENABLED = False" in output


@pytest.mark.parametrize(("command", "script", "args", "add_dry_run"), [
    ("backup", "guard/gate1/tools/gate1_readonly_probe.py",
     ["--full-73", "--output-dir", "a b", "--second-backup-dir", "c", "--official-dir", "d"], True),
    ("backup", "guard/gate1/tools/gate1_readonly_probe.py", ["--cleanup-only"], False),
    ("guard", "guard/m3/tools/gate2_live_m3.py",
     ["--universal-dir", "测试 构建", "--guard-abi", "v2", "--op", "status"], True),
    ("guard", "guard/m3/tools/gate2_live_m3.py", ["--cleanup-only"], False),
    ("apply", "aspect6/applier/tools/gate3_live_aspect6.py",
     ["--profile", "auto", "--baseline-dir", "my backup"], True),
    ("apply", "aspect6/applier/tools/gate3_live_aspect6.py", ["--dry-run"], False),
    ("apply", "aspect6/applier/tools/gate3_live_aspect6.py", ["--cleanup-only"], True),
    ("apply", "aspect6/applier/tools/gate3_live_aspect6.py", ["--live"], False),
])
def test_gate_arguments_without_running_gate(command, script, args, add_dry_run):
    from aspect6.tools import a7c2_workflow as workflow

    assert workflow.ASPECT6_LIVE_DEVICE_ENABLED is workflow.CAMERA_WRITE_ENABLED is False
    with patch.object(subprocess, "run") as run:
        run.return_value.returncode = 17
        assert workflow.main([command, *args]) == 17
    run.assert_called_once()
    argv = run.call_args.args[0]
    assert argv[:3] == [sys.executable, "-B", str(ROOT / script)]
    assert argv[3:] == (["--dry-run"] if add_dry_run else []) + args
    assert run.call_args.kwargs["env"] == {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


def test_windows_build_font_is_local_to_child(monkeypatch, tmp_path):
    from aspect6.tools import a7c2_workflow as workflow

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("WINDIR", str(tmp_path))
    monkeypatch.delenv("ASPECT6_ICON_FONT", raising=False)
    with patch.object(Path, "is_file", return_value=True), patch.object(subprocess, "run") as run:
        workflow.main(["build", "--help"])
        font = tmp_path / "Fonts" / "arialbd.ttf"
        assert run.call_args.kwargs["env"]["ASPECT6_ICON_FONT"] == str(font)
        assert "ASPECT6_ICON_FONT" not in os.environ
        monkeypatch.setenv("ASPECT6_ICON_FONT", "custom.ttf")
        workflow.main(["build", "--help"])
        assert run.call_args.kwargs["env"]["ASPECT6_ICON_FONT"] == "custom.ttf"


def test_stock_preflight(tmp_path):
    report = tmp_path / "检查 结果.json"
    md = tmp_path / "检查 结果.md"
    run_cli("preflight", "--baseline-dir", STOCK, "--json-out", report, "--md-out", md)
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["classification"] == "stock_201" and data["target_count"] == 73
    assert not data["conflicts"] and "stock_201" in md.read_text(encoding="utf-8")


def test_conflict_exit_code(tmp_path):
    baseline = tmp_path / "empty"
    baseline.mkdir()
    output = run_cli("preflight", "--baseline-dir", baseline, expected=2)
    assert json.loads(output)["classification"] == "conflict_blocked"
    out = tmp_path / "blocked"
    run_cli("build", "--baseline-dir", baseline, "--out-dir", out, expected=2)
    report = json.loads((out / "preflight_report.json").read_text(encoding="utf-8"))
    assert report["classification"] == "conflict_blocked"


def test_stock_roundtrip(tmp_path):
    out = tmp_path / "构建 结果"
    output = run_cli("build", "--baseline-dir", STOCK, "--out-dir", out, "--profile", "auto", "--skip-shim")
    data = json.loads((out / "universal_build_summary.json").read_text(encoding="utf-8"))
    assert "roundtrip=73/73" in output
    assert data["resolved_profile"] == "stock_201" and data["live_device_enabled"] is False
    assert data["shim"] is None
    assert data["host_roundtrip"] == {
        "forward_sha256_match": 73, "rollback_sha256_match": 73, "status": "PASS",
    }


def test_missing_workbench(tmp_path, monkeypatch, capsys):
    from aspect6.tools import a7c2_workflow as workflow

    monkeypatch.setattr(workflow, "ROOT", tmp_path)
    for flag, filename in (("--print-path", "index.html"), ("--backup-gui", "aspect6_backup.py")):
        assert workflow.main(["workbench", flag]) != 0
        error = capsys.readouterr().err
        assert filename in error and "Traceback" not in error


def test_workbench_local_targets(capsys):
    from aspect6.tools import a7c2_workflow as workflow

    page = ROOT / "workbench/index.html"
    gui = ROOT / "workbench/aspect6_backup.py"
    with patch.object(Path, "is_file", return_value=True), patch("webbrowser.open") as browser:
        assert workflow.main(["workbench", "--print-path"]) == 0
        assert capsys.readouterr().out.strip() == str(page)
        browser.assert_not_called()
        assert workflow.main(["workbench", "--open"]) == 0
        browser.assert_called_once_with(page.as_uri())
        with patch.object(subprocess, "run") as run:
            run.return_value.returncode = 3
            assert workflow.main(["workbench", "--backup-gui"]) == 3
            assert run.call_args.args[0] == [sys.executable, "-B", str(gui)]
            assert run.call_args.kwargs["env"]["PYTHONDONTWRITEBYTECODE"] == "1"


@pytest.mark.skipif(sys.platform == "win32", reason="macOS Bash launchers need POSIX executable bits")
def test_macos_launchers():
    for name in ("a7c2-workflow.sh", "a7c2-workflow.command", "install-deps-macos.sh"):
        script = MAC / name
        assert os.access(script, os.X_OK)
        subprocess.run(["bash", "-n", script], check=True, env=ENV)
    env = {**ENV, "PATH": str(Path(sys.executable).parent) + os.pathsep + ENV["PATH"]}
    output = subprocess.check_output([MAC / "a7c2-workflow.sh", "doctor", "--json"], env=env, cwd=MAC)
    report = json.loads(output)
    assert report["usb_enumerated"] is report["camera_write_enabled"] is False
    menu = subprocess.run([MAC / "a7c2-workflow.command"], env=env, cwd=ROOT, check=True,
                          input=b"2\n0\n", capture_output=True, timeout=30)
    assert b"Dry-Run" in menu.stdout and b"CAMERA_WRITE_ENABLED = False" in menu.stdout


def test_windows_syntax_and_encoding():
    for name in ("a7c2-workflow.ps1", "install-deps-windows.ps1"):
        script = WIN / name
        assert script.read_bytes().startswith(b"\xef\xbb\xbf")  # Windows PowerShell 5.1
        source = script.read_text(encoding="utf-8-sig")
        depth = 0
        for line in source.splitlines():
            code = re.sub(r"""'(?:''|[^'])*'|"(?:`.|[^"`])*"|#.*""", "", line)
            assert '"' not in code and "'" not in code, line
            for brace in re.findall(r"[{}]", code):
                depth += 1 if brace == "{" else -1
                assert depth >= 0
        assert depth == 0
        shell = shutil.which("pwsh") or shutil.which("powershell.exe")
        if shell:
            check = ("$tokens=$errors=$null; "
                     "[void][System.Management.Automation.Language.Parser]::ParseFile("
                     "$env:SCRIPT_FILE,[ref]$tokens,[ref]$errors); if ($errors) {throw $errors}")
            subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", check],
                           env={**ENV, "SCRIPT_FILE": str(script)}, check=True)
    bat = (WIN / "a7c2-workflow.bat").read_text(encoding="utf-8")
    assert "chcp 65001" in bat and "-ExecutionPolicy Bypass" in bat
    assert '"%~dp0a7c2-workflow.ps1" %*' in bat


def test_guides_and_privacy():
    for file in [MAC / "README-macOS.md", WIN / "README-Windows.md",
                 WIN / "a7c2-workflow.ps1", WIN / "install-deps-windows.ps1"]:
        source = file.read_text(encoding="utf-8-sig")
        for term in ("054C:0336", "054C:0E8A", "USBSTOR", "Zadig", "WinUSB", "libusbK"):
            assert term in source
        if file.suffix == ".md":
            assert "P0-01" in source and "False" in source
    for file in [CLI, Path(__file__), *MAC.glob("*"), *WIN.glob("*")]:
        if file.is_file():
            source = file.read_text(encoding="utf-8-sig")
            assert not re.search(r"[/\\](?:Users|home)[/\\]", source, re.I)
            # The stock fixture date is the only long hexadecimal string we expect.
            assert set(re.findall(r"[0-9a-f]{8,}", source, re.I)) <= {"20261028"}
            assert "mark" + "donish" not in source.lower()
