"""Strictly offline coverage for the Aspect6 session tools."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import Mock, patch
from zipfile import ZipFile

import pytest

from aspect6.tools import a7c2_workflow as cli
from aspect6.tools import universal_injector as workflow


ROOT = Path(__file__).resolve().parents[2]
STOCK = ROOT / "backups/stock_201_20261028/original"
PIN = "A7C2_PINNED_SERIAL_SHA256"
UNLOCK = "A7C2_UNLOCK_UNIVERSAL_LIVE"
SYNTHETIC = hashlib.sha256(b"synthetic test identity").hexdigest()
TARGETS = ("/usr/bin/bootin.elf", "/cp/cpapp-b.bin")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.delenv(UNLOCK, raising=False)
    monkeypatch.delenv(PIN, raising=False)
    assert workflow.ASPECT6_LIVE_DEVICE_ENABLED is workflow.CAMERA_WRITE_ENABLED is False


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data) + "\n", encoding="utf-8", newline="\n")


def test_existing_workers_and_elf_invariants():
    runner = Mock(side_effect=AssertionError("Unexpected worker subprocess"))
    workers = workflow.prepare_workers(runner=runner)["workers"]
    assert set(workers) == {"gate1_probe.so", "m3_guard_worker.so", "aspect6_apply_worker.so"}
    for name, item in workers.items():
        path = ROOT / item["path"]
        assert path.name == name and 0 < item["bytes"] == path.stat().st_size <= 32768
        assert item["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert item["e_machine"] == "EM_AARCH64" and item["e_type"] == "ET_DYN"
        assert item["dt_needed"] == item["undef_syms"] == []
        assert item["rela_count"] == 0
    runner.assert_not_called()


@pytest.mark.parametrize(("key", "value"), [
    ("bytes", 0), ("sha256", "0" * 64), ("dt_needed", ["libc"]),
    ("undef_syms", ["unexpected"]), ("rela_count", 1), ("rela_count", False),
])
def test_bad_worker_manifest_is_rejected(monkeypatch, tmp_path, key, value):
    build = Path("guard/gate1/build")
    (tmp_path / build).mkdir(parents=True)
    shutil.copyfile(ROOT / build / "gate1_probe.so", tmp_path / build / "gate1_probe.so")
    manifest = build / "gate1_build_manifest.json"
    data = json.loads((ROOT / manifest).read_text(encoding="utf-8"))
    data["gate1_probe_so"][key] = value
    write_json(tmp_path / manifest, data)
    monkeypatch.setattr(workflow, "ROOT", tmp_path)
    with pytest.raises(RuntimeError, match="gate1_probe"):
        workflow.prepare_workers()


def test_stock_roundtrip_dry_checks_and_resume(tmp_path, monkeypatch):
    session = tmp_path / "sess"
    monkeypatch.setenv(UNLOCK, "1")
    monkeypatch.setenv(PIN, SYNTHETIC)
    calls = []

    def observe(cmd, env):
        assert cmd[:2] == [sys.executable, "-B"]
        assert env["PYTHONDONTWRITEBYTECODE"] == env["PYTHONUTF8"] == "1"
        assert env.get("DYLD_LIBRARY_PATH") == os.environ.get("DYLD_LIBRARY_PATH")
        assert PIN not in env and UNLOCK not in env
        assert "--live" not in cmd and "--i-understand-hardware-risks" not in cmd
        script = Path(cmd[2]).name
        if script.startswith("gate"):
            assert "--dry-run" in cmd and "--universal-dir" in cmd
            assert cmd[cmd.index("--guard-abi") + 1] == "v2"
        calls.append(script)
        return subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8")

    report = workflow.run_inject(session, baseline_dir=STOCK, runner=observe)
    assert calls == ["preflight_baseline.py", "build_universal.py",
                     "gate2_live_m3.py", "gate3_live_aspect6.py"]
    assert report["status"] == "DRY_RUN_PASS" and report["exit_code"] == 0
    assert report["host_roundtrip"] == {
        "forward_sha256_match": 73, "rollback_sha256_match": 73, "status": "PASS",
    }
    state = workflow.get_workflow_status(session)
    assert state["stage"] == "dry_run_complete" and state["mode"] == "dry_run"
    assert state["resolved_profile"] == "stock_201" and state["schema_version"] == 1
    assert 0 < state["bytes_worst_case"] < 1024 ** 2 and len(state["tx_generation"]) == 64
    assert state["completed_stages"][:4] == [
        "prepare_workers", "gate1_backup", "preflight", "universal_build",
    ]
    assert state["serial_pin_prefix"] == SYNTHETIC[:12] and state["serial_pinned"]
    raw = (session / "workflow_state.json").read_bytes()
    assert b"\r" not in raw and SYNTHETIC.encode() not in raw
    assert str(ROOT).encode() not in raw and str(tmp_path).encode() not in raw
    calls.clear()
    assert workflow.run_inject(session, baseline_dir=STOCK, runner=observe)["status"] == "DRY_RUN_PASS"
    assert "build_universal.py" not in calls
    calls.clear()
    back = workflow.run_rollback(session, baseline_dir=STOCK, runner=observe)
    assert back["status"] == "DRY_RUN_ROLLBACK_PASS"
    assert calls == ["gate3_live_aspect6.py", "gate2_live_m3.py"]
    assert workflow.get_workflow_status(session)["stage"] == "dry_run_complete"


def test_no_baseline_is_passive_and_atomic(tmp_path, monkeypatch):
    session = tmp_path / "新 会话"
    native_open = os.open

    def no_directory_open(path, *args, **kwargs):
        assert not os.path.isdir(path)
        return native_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", no_directory_open)
    assert workflow.get_workflow_status(session)["stage"] == "not_started"
    assert not session.exists()
    report = workflow.run_inject(session)
    assert report["status"] == "DRY_RUN_AWAITING_BASELINE"
    assert report["usb_enumerated"] is False and "--baseline-dir" in report["message"]
    assert workflow.get_workflow_status(session)["stage"] == "awaiting_baseline"
    assert [p.name for p in session.iterdir()] == ["workflow_state.json"]


def test_conflict_stops_before_build(tmp_path, capsys):
    baseline = shutil.copytree(STOCK, tmp_path / "baseline")
    (baseline / "libmpr.so").write_bytes(b"truncated")
    session = tmp_path / "sess"
    assert cli.main(["inject", "--session-dir", str(session), "--baseline-dir", str(baseline)]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "conflict_blocked" and report["exit_code"] == 2
    assert workflow.get_workflow_status(session)["stage"] == "conflict_blocked"
    assert not (session / "universal_build").exists()
    assert json.loads((session / "preflight_report.json").read_text(encoding="utf-8"))["conflicts"]


def test_internal_baseline_resumes_after_interruption(tmp_path):
    session = tmp_path / "sess"
    primary = session / "backup_primary"
    baseline = shutil.copytree(STOCK, primary / "original")
    write_json(primary / "gate1_manifest.json", {"identity": {"serial_sha256": SYNTHETIC}})
    runner = Mock(return_value=subprocess.CompletedProcess([], 9))
    with pytest.raises(subprocess.CalledProcessError) as error:
        workflow.run_inject(session, baseline_dir=baseline, runner=runner)
    assert error.value.returncode == 9
    state = workflow.get_workflow_status(session)
    assert state["stage"] == "gate1_backup" and state["baseline_rel"] == "backup_primary/original"
    assert state["serial_pin_prefix"] == SYNTHETIC[:12]
    report = workflow.run_inject(session, skip_shim=True)
    assert report["status"] == "DRY_RUN_BUILD_ONLY" and report["resolved_profile"] == "stock_201"
    assert report["skipped_checks"] == ["gate2_dry_run", "gate3_dry_run"]
    assert SYNTHETIC not in (session / "workflow_state.json").read_text(encoding="utf-8")
    with pytest.raises(RuntimeError, match="shim"):
        workflow.run_rollback(session, runner=runner)
    runner.assert_called_once()


def test_missing_external_baseline_preserves_checkpoint(tmp_path):
    state = {"schema_version": 1, "mode": "dry_run", "stage": "preflight", "external_baseline": True}
    path = tmp_path / "workflow_state.json"
    write_json(path, state)
    before = path.read_bytes()
    runner = Mock(side_effect=AssertionError("No implicit new session"))
    result = workflow.run_inject(tmp_path, runner=runner)
    assert result["status"] == "DRY_RUN_AWAITING_BASELINE" and "--baseline-dir" in result["message"]
    assert before == path.read_bytes()
    runner.assert_not_called()


@pytest.mark.parametrize("bad", [
    {"stage": None}, {"schema_version": True}, {"baseline_rel": "../other"},
    {"baseline_rel": []}, {"serial_pin_prefix": SYNTHETIC}, {"stage": "x", "mode": []},
])
def test_invalid_state_fails_cleanly(tmp_path, bad, capsys):
    file = tmp_path / "workflow_state.json"
    write_json(file, {"schema_version": 1, "stage": "preflight", "mode": "dry_run", **bad})
    before = file.read_bytes()
    assert cli.main(["status", "--session-dir", str(tmp_path)]) == 1
    error = capsys.readouterr().err
    assert "Traceback" not in error and SYNTHETIC not in error
    assert file.read_bytes() == before


def test_protected_outputs_and_live_checkpoint_are_read_only(tmp_path):
    runner = Mock(side_effect=AssertionError("No child operations"))
    with pytest.raises(ValueError):
        workflow.run_inject(tmp_path / "session", baseline_dir=tmp_path, runner=runner)
    assert not (tmp_path / "session").exists()
    with pytest.raises(ValueError):
        workflow.export_diagnostics(tmp_path, tmp_path / "backup_primary/check.zip")
    assert not (tmp_path / "backup_primary").exists()
    file = tmp_path / "workflow_state.json"
    write_json(file, {"schema_version": 1, "stage": "completed", "mode": "live"})
    before = file.read_bytes()
    with pytest.raises(RuntimeError):
        workflow.run_inject(tmp_path, runner=runner)
    runner.assert_not_called()
    assert file.read_bytes() == before


@pytest.mark.parametrize(("stage", "folder", "phase", "verified"), [
    ("awaiting_reboot_after_stage_apply", "gate3_post_commit_status", "trial", False),
    ("completed", "gate3_post_commit_status", "committed", True),
    ("awaiting_reboot_after_stage_rollback", "gate3_post_rollback_status", "recovering", False),
    ("rolled_back_clean", "gate3_post_rollback_status", "rolled_back", True),
])
def test_status_checks_recorded_phase_without_modifying_state(tmp_path, stage, folder, phase, verified):
    generation = hashlib.sha256(b"generation").hexdigest()
    file = tmp_path / "workflow_state.json"
    write_json(file, {"schema_version": 1, "stage": stage, "mode": "live", "tx_generation": generation})
    before = file.read_bytes()
    decoded = {"phase": phase, "generation": generation}
    result = {"op_name": "status", "ok": True, "tx_generation": generation,
              "readback": {"after": {"guard_state": {"decoded": decoded}}}}
    write_json(tmp_path / folder / "a6_result.json", result)
    status = workflow.get_workflow_status(tmp_path)
    assert status["recorded_phase"] == phase and status["phase_verified"] is verified
    assert ("shot_checklist" in status) == (phase == "committed")
    decoded["generation"] = "0" * 64
    write_json(tmp_path / folder / "a6_result.json", result)
    assert workflow.get_workflow_status(tmp_path)["phase_verified"] is False
    assert file.read_bytes() == before


@pytest.mark.parametrize("operation", [workflow.run_inject, workflow.run_rollback])
@pytest.mark.parametrize("bad", [
    {"confirm_battery_over_50": False}, {"confirm_hardware_risks": False},
    {"confirm_firmware": "2.00"}, {"confirm_battery_over_50": 1}, {},
])
def test_live_refusal_precedes_all_children(operation, bad, tmp_path, monkeypatch):
    monkeypatch.setenv(PIN, "0" * 64 if not bad else SYNTHETIC)
    monkeypatch.setenv(UNLOCK, "1")
    runner = Mock(side_effect=AssertionError("No live calls"))
    options = dict(confirm_battery_over_50=True, confirm_hardware_risks=True, confirm_firmware="2.01")
    with pytest.raises((RuntimeError, ValueError)):
        operation(tmp_path / "session", baseline_dir=STOCK, live=True, runner=runner, **{**options, **bad})
    runner.assert_not_called()
    assert not list(tmp_path.iterdir())


def test_resumable_five_call_mocked_live_lifecycle(tmp_path, monkeypatch):
    session = tmp_path / "live_sess"
    monkeypatch.setenv(PIN, SYNTHETIC)
    monkeypatch.setenv(UNLOCK, "1")
    seen = []

    def fake_runner(cmd, env):
        script = Path(cmd[2]).name
        seen.append((script, list(cmd[3:]), env.get("A7C2_UNLOCK_UNIVERSAL_LIVE"), env.get(PIN)))
        if script == "preflight_baseline.py":
            out_json = Path(cmd[cmd.index("--json-out") + 1])
            write_json(out_json, {"classification": "stock_201", "conflicts": [], "target_count": 73,
                                  "live_device_enabled": False})
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if script == "build_universal.py":
            out_dir = Path(cmd[cmd.index("--out-dir") + 1])
            write_json(out_dir / "universal_build_summary.json", {
                "status": "PASS", "live_device_enabled": False, "conflicts": [], "exit_code": 0,
                "preflight": {"classification": "stock_201", "conflicts": [], "target_count": 73,
                              "live_device_enabled": False},
                "resolved_profile": "stock_201", "tx_generation": "ab" * 32,
                "bytes_worst_case": 453094, "shim": {"elf_bytes": 25584},
                "host_roundtrip": {"status": "PASS", "forward_sha256_match": 73, "rollback_sha256_match": 73},
            })
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if script == "gate3_live_aspect6.py" and "status" in cmd:
            out_dir = Path(cmd[cmd.index("--output-dir") + 1])
            phase = "committed" if "post_commit" in out_dir.name else "rolled_back"
            write_json(out_dir / "a6_result.json", {
                "op_name": "status", "ok": True, "tx_generation": "ab" * 32,
                "readback": {"after": {"guard_state": {"decoded": {"phase": phase, "generation": "ab" * 32}}}},
            })
        return subprocess.CompletedProcess(cmd, 0, "", "")

    opts = dict(baseline_dir=STOCK, live=True, confirm_battery_over_50=True,
                confirm_firmware="2.01", confirm_hardware_risks=True, runner=fake_runner)

    r1 = workflow.run_inject(session, **opts)
    assert r1["status"] == "AWAITING_COLD_REBOOT" and r1["stage"] == "awaiting_reboot_after_guard_install"
    assert [s[0] for s in seen] == ["preflight_baseline.py", "build_universal.py", "gate2_live_m3.py"]
    assert seen[-1][2] == "1" and seen[-1][3] == SYNTHETIC and "--i-understand-hardware-risks" in seen[-1][1]
    assert seen[0][2] is None and seen[1][2] is None

    seen.clear()
    r2 = workflow.run_inject(session, **opts)
    assert r2["status"] == "AWAITING_COLD_REBOOT" and r2["stage"] == "awaiting_reboot_after_stage_apply"
    assert [s[0] for s in seen] == ["gate2_live_m3.py", "gate3_live_aspect6.py", "gate3_live_aspect6.py"]
    assert all(s[2] == "1" and s[3] == SYNTHETIC for s in seen)

    seen.clear()
    r3 = workflow.run_inject(session, **opts)
    assert r3["status"] == "COMPLETED" and r3["stage"] == "completed" and r3["shot_checklist"]
    assert [s[0] for s in seen] == ["gate3_live_aspect6.py"]

    seen.clear()
    r4 = workflow.run_rollback(session, **opts)
    assert r4["status"] == "AWAITING_COLD_REBOOT" and r4["stage"] == "awaiting_reboot_after_stage_rollback"
    assert [s[0] for s in seen] == ["gate3_live_aspect6.py"] and "stage-rollback" in seen[0][1]

    seen.clear()
    r5 = workflow.run_rollback(session, **opts)
    assert r5["status"] == "ROLLED_BACK_CLEAN" and r5["stage"] == "rolled_back_clean"
    assert [s[0] for s in seen] == ["gate3_live_aspect6.py", "gate2_live_m3.py"] and "uninstall" in seen[1][1]


def test_prepare_workers_force_rebuilds_via_runner(tmp_path, monkeypatch):
    build_calls = []

    def fake_build(cmd, env):
        build_calls.append(Path(cmd[2]).name)
        assert env["PYTHONDONTWRITEBYTECODE"] == "1" and PIN not in env
        return subprocess.CompletedProcess(cmd, 0, "", "")

    res = workflow.prepare_workers(force=True, runner=fake_build)
    assert res["status"] == "WORKERS_VERIFIED"
    assert build_calls == ["build_gate1_probe.py", "build_m3_worker.py", "build_applier_worker.py"]
    assert set(res["rebuilt"]) == {"gate1_probe.so", "m3_guard_worker.so", "aspect6_apply_worker.so"}


def test_live_without_serial_pin_refuses_before_gate2(tmp_path, monkeypatch):
    monkeypatch.delenv(PIN, raising=False)
    monkeypatch.setenv(UNLOCK, "1")
    runner = Mock(side_effect=AssertionError("Should refuse before calling children"))
    with pytest.raises(ValueError, match="A7C2_PINNED_SERIAL_SHA256"):
        workflow.run_inject(
            tmp_path / "s", baseline_dir=STOCK, live=True,
            confirm_battery_over_50=True, confirm_firmware="2.01",
            confirm_hardware_risks=True, runner=runner,
        )
    runner.assert_not_called()


def test_audit_regressions_live_opt_in_order_modes_resume_and_redaction(tmp_path, monkeypatch):
    opts = dict(live=True, confirm_battery_over_50=True, confirm_firmware="2.01", confirm_hardware_risks=True)
    runner = Mock(side_effect=AssertionError("unexpected call"))

    # B-02: missing A7C2_UNLOCK_UNIVERSAL_LIVE=1 refuses even when all flags are True.
    monkeypatch.setenv(PIN, SYNTHETIC)
    monkeypatch.delenv(UNLOCK, raising=False)
    with pytest.raises(RuntimeError, match="A7C2_UNLOCK_UNIVERSAL_LIVE=1"):
        workflow.run_inject(tmp_path / "b02", baseline_dir=STOCK, runner=runner, **opts)
    with pytest.raises(RuntimeError, match="A7C2_UNLOCK_UNIVERSAL_LIVE=1"):
        workflow.run_rollback(tmp_path / "b02", baseline_dir=STOCK, runner=runner, **opts)
    runner.assert_not_called()

    # B-03: prepare_workers runs BEFORE Gate 1 live backup, and Gate 1 env strips unlock/pin.
    monkeypatch.setenv(UNLOCK, "1")
    order = []
    def g1_stop(cmd, env):
        order.append((Path(cmd[2]).name, env.get(UNLOCK), env.get(PIN)))
        return subprocess.CompletedProcess(cmd, 11, "", "")
    with patch.object(workflow, "prepare_workers", side_effect=lambda runner=None: order.append(("prepare_workers", None, None))):
        with pytest.raises(subprocess.CalledProcessError) as exc:
            workflow.run_inject(tmp_path / "b03", baseline_dir=None, runner=g1_stop, **opts)
    assert exc.value.returncode == 11
    assert order == [("prepare_workers", None, None), ("gate1_readonly_probe.py", None, None)]

    # H-01: live inject/rollback refuse dry_run sessions.
    dry = tmp_path / "dry"
    write_json(dry / "workflow_state.json", {"schema_version": 1, "stage": "dry_run_complete", "mode": "dry_run"})
    with pytest.raises(RuntimeError, match="离线演练会话"):
        workflow.run_inject(dry, baseline_dir=STOCK, runner=runner, **opts)
    with pytest.raises(RuntimeError, match="非实机会话"):
        workflow.run_rollback(dry, baseline_dir=STOCK, runner=runner, **opts)

    # H-02 & H-03 & H-04: resume enforces generation match, serial prefix continuity, and fresh evidence dirs.
    res_sess = tmp_path / "resume"
    gen = "cd" * 32
    write_json(res_sess / "workflow_state.json", {
        "schema_version": 1, "stage": "awaiting_reboot_after_stage_apply", "mode": "live",
        "tx_generation": gen, "serial_pinned": True, "serial_pin_prefix": SYNTHETIC[:12],
    })
    (res_sess / "gate3_post_commit_status").mkdir()
    (res_sess / "gate3_post_commit_status/old.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv(PIN, "f" * 64)
    with pytest.raises(RuntimeError, match="序列号指纹"):
        workflow.run_inject(res_sess, baseline_dir=STOCK, runner=runner, **opts)

    monkeypatch.setenv(PIN, SYNTHETIC)
    allocated = []
    def bad_gen(cmd, env):
        out = Path(cmd[cmd.index("--output-dir") + 1])
        allocated.append(out.name)
        write_json(out / "a6_result.json", {
            "op_name": "status", "ok": True, "tx_generation": "0" * 64,
            "readback": {"after": {"guard_state": {"decoded": {"phase": "committed", "generation": "0" * 64}}}},
        })
        return subprocess.CompletedProcess(cmd, 0, "", "")
    with pytest.raises(RuntimeError, match="代次不匹配"):
        workflow.run_inject(res_sess, baseline_dir=STOCK, runner=bad_gen, **opts)
    assert allocated == ["gate3_post_commit_status_02"]

    # M-1: partial worker pair raises RuntimeError without invoking builder.
    partial = tmp_path / "partial"
    pbuild = partial / "guard/gate1/build"
    pbuild.mkdir(parents=True)
    (pbuild / "gate1_probe.so").write_bytes(b"stub")
    monkeypatch.setattr(workflow, "ROOT", partial)
    with pytest.raises(RuntimeError, match="不完整"):
        workflow.prepare_workers(runner=runner)
    runner.assert_not_called()


def test_diagnostics_redacts_raw_serial_and_usb_cold_reboot_status(tmp_path):
    session = tmp_path / "diag"
    write_json(session / "workflow_state.json", {
        "serial": "SN-RAW-TEST-1", "serial_number": "SN-RAW-TEST-2",
        "serial_sha256": SYNTHETIC, "nested": {"camera_serial": "SN-RAW-TEST-3"},
    })
    archive = tmp_path / "diag.zip"
    assert workflow.export_diagnostics(session, archive)["exit_code"] == 0
    with ZipFile(archive) as z:
        body = z.read("workflow_state.json").decode("utf-8")
    for leaked in ("SN-RAW-TEST-1", "SN-RAW-TEST-2", "SN-RAW-TEST-3", SYNTHETIC):
        assert leaked not in body

    class NeedsRebootSession:
        normal_usb_returned = False
        recovery_notice = "WIN_096F_NOTE"
        def __enter__(self):
            return self
        def __exit__(self, *_):
            pass
        def read_path(self, path, missing=False):
            return path.encode()

    from guard.gate1.tools import usb_transport
    with patch.object(usb_transport, "Gate1ReadOnlySession", NeedsRebootSession):
        res = workflow.run_usb_check(live=True)
    assert res["status"] == "PASS_NEEDS_COLD_REBOOT"
    assert res["normal_usb_returned"] is False and res["recovery_notice"] == "WIN_096F_NOTE"


def test_reaudit_regressions_paths_recovery_modes_and_usb_flag(tmp_path, monkeypatch):
    opts = dict(live=True, confirm_battery_over_50=True, confirm_firmware="2.01", confirm_hardware_risks=True)
    monkeypatch.setenv(UNLOCK, "1")
    monkeypatch.setenv(PIN, SYNTHETIC)
    never = Mock(side_effect=AssertionError("unexpected subprocess"))

    # B-03: protected second_backup_dir and overlapping official_dir rejected before Gate 1.
    with pytest.raises(ValueError, match="重叠"):
        workflow.run_inject(tmp_path / "b03_sec", second_backup_dir=workflow.ROOT / "backups/bad_second",
                            runner=never, **opts)
    off = tmp_path / "b03_off" / "universal_build" / "ref"
    off.mkdir(parents=True)
    with pytest.raises(ValueError, match="重叠"):
        workflow.run_inject(tmp_path / "b03_off", official_dir=off, runner=never, **opts)
    never.assert_not_called()

    # H-01: persisted dry_run/not_started refused by live; offline rollback refuses live checkpoint.
    d_ns = tmp_path / "dry_ns"
    write_json(d_ns / "workflow_state.json", {"schema_version": 1, "stage": "not_started", "mode": "dry_run"})
    with pytest.raises(RuntimeError, match="离线演练会话"):
        workflow.run_inject(d_ns, baseline_dir=STOCK, runner=never, **opts)
    l_sess = tmp_path / "live_ro"
    write_json(l_sess / "workflow_state.json", {"schema_version": 1, "stage": "completed", "mode": "live"})
    with pytest.raises(RuntimeError, match="实机会话"):
        workflow.run_rollback(l_sess, baseline_dir=STOCK, runner=never)

    # H-03: missing serial_pin_prefix refused on resume.
    no_pin = tmp_path / "no_pin_prefix"
    write_json(no_pin / "workflow_state.json", {
        "schema_version": 1, "stage": "awaiting_reboot_after_guard_install",
        "mode": "live", "tx_generation": "ab" * 32,
    })
    with pytest.raises(RuntimeError, match="序列号指纹"):
        workflow.run_inject(no_pin, baseline_dir=STOCK, runner=never, **opts)

    # H-04 BLOCKER: recovery from universal_build / gate2_install_pending via inject & rollback.
    rec_in = tmp_path / "rec_inject"
    gen = "ef" * 32
    write_json(rec_in / "workflow_state.json", {
        "schema_version": 1, "stage": "gate2_install_pending", "mode": "live",
        "tx_generation": gen, "serial_pinned": True, "serial_pin_prefix": SYNTHETIC[:12],
    })
    def already_installed(cmd, env):
        out = Path(cmd[cmd.index("--output-dir") + 1])
        write_json(out / "m3_result.json", {
            "ok": True,
            "readback": {"after": {"guard_state": {"decoded": {"generation": gen, "phase": "rolled_back"}}}},
        })
        return subprocess.CompletedProcess(cmd, 0, "", "")
    r_rec = workflow.run_inject(rec_in, baseline_dir=STOCK, runner=already_installed, **opts)
    assert r_rec["status"] == "AWAITING_COLD_REBOOT"
    assert r_rec["stage"] == "awaiting_reboot_after_guard_install"

    rec_rb = tmp_path / "rec_rb"
    write_json(rec_rb / "workflow_state.json", {
        "schema_version": 1, "stage": "universal_build", "mode": "live",
        "tx_generation": gen, "serial_pinned": True, "serial_pin_prefix": SYNTHETIC[:12],
    })
    calls = []
    def rb_ok(cmd, env):
        op = cmd[cmd.index("--op") + 1]
        calls.append((Path(cmd[2]).name, op))
        if op == "status":
            out = Path(cmd[cmd.index("--output-dir") + 1])
            write_json(out / "m3_result.json", {
                "ok": True,
                "readback": {"after": {"guard_state": {"decoded": {"generation": gen, "phase": "rolled_back"}}}},
            })
        return subprocess.CompletedProcess(cmd, 0, "", "")
    r_rb = workflow.run_rollback(rec_rb, baseline_dir=STOCK, runner=rb_ok, **opts)
    assert r_rb["status"] == "ROLLED_BACK_CLEAN"
    assert calls == [("gate2_live_m3.py", "status"), ("gate2_live_m3.py", "uninstall")]

    rec_absent = tmp_path / "rec_absent"
    write_json(rec_absent / "workflow_state.json", {
        "schema_version": 1, "stage": "gate2_install_pending", "mode": "live",
        "tx_generation": gen, "serial_pinned": True, "serial_pin_prefix": SYNTHETIC[:12],
    })
    calls.clear()
    def rb_absent(cmd, env):
        op = cmd[cmd.index("--op") + 1]
        calls.append((Path(cmd[2]).name, op))
        out = Path(cmd[cmd.index("--output-dir") + 1])
        write_json(out / "m3_result.json", {
            "ok": True,
            "readback": {"after": {"bootin_real": {"present": False}, "guard_state": {"present": False}}},
        })
        return subprocess.CompletedProcess(cmd, 0, "", "")
    r_abs = workflow.run_rollback(rec_absent, baseline_dir=STOCK, runner=rb_absent, **opts)
    assert r_abs["status"] == "ROLLED_BACK_CLEAN" and calls == [("gate2_live_m3.py", "status")]

    # H-04 partial: failed status retry updates artifact pointer so passive status no longer shows stale pass.
    stale = tmp_path / "stale_status"
    write_json(stale / "gate3_post_commit_status/a6_result.json", {
        "op_name": "status", "ok": True, "tx_generation": gen,
        "readback": {"after": {"guard_state": {"decoded": {"phase": "committed", "generation": gen}}}},
    })
    write_json(stale / "workflow_state.json", {
        "schema_version": 1, "stage": "awaiting_reboot_after_stage_apply", "mode": "live",
        "tx_generation": gen, "serial_pinned": True, "serial_pin_prefix": SYNTHETIC[:12],
        "artifacts": {"gate3_post_commit_status": "gate3_post_commit_status"},
    })
    def fail_status(cmd, env):
        return subprocess.CompletedProcess(cmd, 9, "", "")
    with pytest.raises(subprocess.CalledProcessError):
        workflow.run_inject(stale, baseline_dir=STOCK, runner=fail_status, **opts)
    assert workflow.get_workflow_status(stale)["phase_verified"] is False

    # H-06: symlinked ancestor dir rejected on status and inject.
    real_dir = tmp_path / "real_parent"
    real_dir.mkdir()
    link_parent = tmp_path / "link_parent"
    link_parent.symlink_to(real_dir)
    with pytest.raises(ValueError, match="符号链接"):
        workflow.get_workflow_status(link_parent / "child")

    # Extra: Gate 1 backup succeeded followed by preflight conflict returns usb_enumerated=True.
    c_sess = tmp_path / "g1_conflict"
    def g1_then_conflict(cmd, env):
        name = Path(cmd[2]).name
        if name == "gate1_readonly_probe.py":
            out = Path(cmd[cmd.index("--output-dir") + 1])
            (out / "original").mkdir(parents=True, exist_ok=True)
            write_json(out / "gate1_manifest.json", {"identity": {"serial_sha256": SYNTHETIC}})
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 2, "", "")
    with patch.object(workflow, "prepare_workers"):
        res_c = workflow.run_inject(c_sess, baseline_dir=None, runner=g1_then_conflict, **opts)
    assert res_c["status"] == "conflict_blocked" and res_c["usb_enumerated"] is True


def test_child_exit_code_and_checkpoint(tmp_path, capsys):
    with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 17)):
        assert cli.main(["inject", "--session-dir", str(tmp_path)]) == 17
    assert "Traceback" not in capsys.readouterr().err
    assert workflow.get_workflow_status(tmp_path)["completed_stages"] == ["prepare_workers"]


def test_gui_dispatch_removes_sensitive_environment(monkeypatch):
    monkeypatch.setenv(PIN, SYNTHETIC)
    monkeypatch.setenv(UNLOCK, "1")
    with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 3)) as run:
        assert cli.main(["gui"]) == 3
    assert run.call_args.args[0] == [sys.executable, "-B", str(ROOT / "aspect6/tools/a7c2_gui.py")]
    env = run.call_args.kwargs["env"]
    assert PIN not in env and UNLOCK not in env
    assert env["PYTHONDONTWRITEBYTECODE"] == env["PYTHONUTF8"] == "1"


@pytest.mark.parametrize("fallback", [False, True])
def test_usb_offline_and_mock_checks(fallback, monkeypatch):
    from guard.gate1.tools import usb_transport

    if fallback:
        monkeypatch.delattr(usb_transport, "run_usb_stability_check", raising=False)
    report = workflow.run_usb_check()
    assert report["read_only"] is True and report["usb_enumerated"] is False
    assert report["rounds"] == 3 and tuple(report["targets"]) == TARGETS
    session = Mock(spec=["read_path"])
    session.read_path.side_effect = lambda path, missing=False: path.encode()
    report = workflow.run_usb_check(_session=session)
    assert report["read_only"] is True and report["usb_enumerated"] is False
    for path in TARGETS:
        assert report["targets"][path]["sha256"] == hashlib.sha256(path.encode()).hexdigest()
    paths = [call.args[0] for call in session.read_path.call_args_list]
    assert [paths.count(p) for p in TARGETS] == [3, 3]
    session.read_path.side_effect = [b"same"] * 3 + [b"diff"] * 3
    with pytest.raises((RuntimeError, ValueError)):
        workflow.run_usb_check(_session=session)


@pytest.mark.parametrize("options", [
    {"rounds": 0}, {"rounds": 1}, {"rounds": True}, {"max_read_seconds": 0},
    {"max_read_seconds": float("nan")}, {"max_read_seconds": float("inf")},
])
def test_usb_bad_limits_before_read(options):
    session = Mock(spec=["read_path"])
    with pytest.raises(ValueError):
        workflow.run_usb_check(_session=session, **options)
    session.read_path.assert_not_called()


def test_fallback_timeout_and_live_refusal():
    class Reader:
        def read_path(self, path):
            return b"offline"

    with patch.object(workflow.time, "monotonic", side_effect=[10, 15]):
        with pytest.raises(TimeoutError):
            workflow.run_usb_check(_session=Reader(), max_read_seconds=1)
    class FakeLiveSession:
        def __enter__(self):
            return self
        def __exit__(self, *_):
            pass
        def read_path(self, path, missing=False):
            return path.encode()
    from guard.gate1.tools import usb_transport
    with patch.object(usb_transport, "Gate1ReadOnlySession", FakeLiveSession):
        res = workflow.run_usb_check(live=True)
        assert res["status"] == "PASS" and res["read_only"] is True and res["usb_enumerated"] is True


def test_export_only_sanitized_reports(tmp_path):
    session = tmp_path / "会话"
    build = session / "universal_build"
    paths = ["/".join(("", "Users", "alice", "secret")),
             "\\".join(("C:", "Users", "bob", "secret")), "/".join(("C:", "Users", "carol", "secret"))]
    data = {"paths": paths, "identity": {"serial_sha256": SYNTHETIC}, "serial_pin_prefix": SYNTHETIC[:12]}
    write_json(session / "workflow_state.json", data)
    write_json(session / "preflight_report.json", data)
    write_json(build / "universal_build_summary.json", data)
    for file in (session / "preflight_report.md", build / "UNIVERSAL_BUILD_REPORT.md"):
        text = "检查\n" + " ".join(paths) + "\n" + json.dumps(data) + '\nserial_sha256="synthetic secret phrase"'
        file.write_text(text, encoding="utf-8", newline="\n")
    for ext in ("ard1", "afd1", "so", "elf", "uxc", "bin", "json", "md"):
        (build / f"other.{ext}").write_bytes(b"private")
    write_json(session / "backup_primary/gate1_manifest.json", data)
    write_json(session / "doctor.json", {"untrusted": True})
    archive = tmp_path / "报告.zip"
    assert workflow.export_diagnostics(session, archive)["exit_code"] == 0
    with ZipFile(archive) as z:
        assert set(z.namelist()) == {
            "workflow_state.json", "preflight_report.md", "preflight_report.json",
            "universal_build/UNIVERSAL_BUILD_REPORT.md",
            "universal_build/universal_build_summary.json", "doctor.json",
        }
        for name in z.namelist():
            text = z.read(name).decode("utf-8")
            if name.endswith(".json"):
                assert isinstance(json.loads(text), dict)
            assert not any(s in text for s in ("alice", "bob", "carol", SYNTHETIC[:12], "private", "phrase"))
        assert json.loads(z.read("doctor.json"))["usb_enumerated"] is False
        assert "检查" in z.read("preflight_report.md").decode("utf-8")


def test_diagnostics_rejects_disguised_binary_and_link(tmp_path):
    session = tmp_path / "session"
    session.mkdir()
    report = session / "preflight_report.md"
    report.write_bytes(b"\x7fELF\x00")
    archive = tmp_path / "out.zip"
    archive.write_bytes(b"original")
    with pytest.raises(ValueError):
        workflow.export_diagnostics(session, archive)
    assert archive.read_bytes() == b"original"
    report.unlink()
    os.link(archive, report)
    with pytest.raises(ValueError):
        workflow.export_diagnostics(session, archive)
    assert archive.read_bytes() == b"original"


def test_passive_cli_without_site_packages(tmp_path):
    env = {**os.environ, "PYTHONPATH": "", "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    for args in (["--help"], ["usb-check"], ["status", "--session-dir", str(tmp_path)],
                 ["export-diagnostics", "--session-dir", str(tmp_path), "--out-zip", str(tmp_path / "d.zip")]):
        out = subprocess.check_output([sys.executable, "-B", "-S", str(Path(cli.__file__)), *args],
                                      env=env, cwd=tmp_path, encoding="utf-8")
        if args[0] == "--help":
            for name in ("prepare-workers", "usb-check", "inject", "rollback", "status", "export-diagnostics", "gui"):
                assert name in out
        else:
            assert json.loads(out)["usb_enumerated"] is False
