"""Offline CLI checks. All camera operations use the v2 in-memory model."""
from __future__ import annotations

import hashlib
import json
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, call

import pytest

from test_universal_gate2_gate3_mock import (
    BOOT, REV, STATE, STOCK, MemoryChannel, g2, g3, offline_pin, stock, tx,
)
import usb_transport as usb

PIN = hashlib.sha256(b"synthetic phase 6 camera").hexdigest()
PIN_ENV = "A7C2_PINNED_SERIAL_SHA256"
UNLOCK = "A7C2_UNLOCK_UNIVERSAL_LIVE"
RISK = "--i-understand-hardware-risks"
RECOVERY = "Offline review candidate: pre-Linux recovery has not been verified"


def test_static_locks_and_alias():
    assert usb is g2.gmt is g3.gmt
    assert usb.CAMERA_WRITE_ENABLED is g3.m3hm.M3_LIVE_DEVICE_ENABLED is False
    assert g3.a6hm.ASPECT6_LIVE_DEVICE_ENABLED is g3.b6.ASPECT6_LIVE_DEVICE_ENABLED is False
    assert json.loads(g2.DEFAULT_ASPECT6_SPEC_PATH.read_text(encoding="utf-8"))["live_device_enabled"] is False


@pytest.mark.parametrize("missing", ["flag", "unlock", "wrong-unlock", "unset", "zero", "nonhex", "short"])
def test_universal_refusal_before_session(monkeypatch, missing):
    if missing == "unset":
        monkeypatch.delenv(PIN_ENV, raising=False)
        monkeypatch.setattr(g3.m3hm, "PINNED_SERIAL_SHA256", "0" * 64)
    else:
        monkeypatch.setenv(PIN_ENV, {"zero": "0" * 64, "nonhex": "x" * 64, "short": PIN[:-1]}.get(missing, PIN))
    if missing == "unlock":
        monkeypatch.delenv(UNLOCK, raising=False)
    else:
        monkeypatch.setenv(UNLOCK, "true" if missing == "wrong-unlock" else "1")
    flags = [] if missing == "flag" else [RISK]
    unopened = Mock(side_effect=AssertionError("unexpected device session"))
    monkeypatch.setattr(g2, "Gate2M3Session", unopened)
    monkeypatch.setattr(g3, "Gate3Aspect6Session", unopened)
    for gate, ops, error in (
        (g3, ("apply", "stage-apply"), RECOVERY),
        (g3, ("precheck", "stage-rollback", "status"), "Universal Gate 3 is offline only"),
        (g2, ("install", "status", "uninstall"), "Universal Gate 2 is offline only"),
    ):
        for op in ops:
            for selector in (["--universal-dir", "unused"], ["--guard-abi", "v2"]):
                with pytest.raises(RuntimeError) as exc:
                    gate.main(["--live", "--op", op, *selector, *flags])
                assert str(exc.value) == error
    unopened.assert_not_called()


def test_apply_requires_unambiguous_v2_build(monkeypatch):
    monkeypatch.setenv(UNLOCK, "1")
    monkeypatch.setenv(PIN_ENV, PIN)
    monkeypatch.setattr(g3, "Gate3Aspect6Session", Mock(side_effect=AssertionError("opened session")))
    for op in ("apply", "stage-apply"):
        for selector in ([], ["--guard-abi", "v2"], ["--guard-abi", "v1", "--universal-dir", "unused"]):
            with pytest.raises(RuntimeError) as exc:
                g3.main(["--live", "--op", op, RISK, *selector])
            assert str(exc.value) == RECOVERY


@pytest.mark.parametrize("session_type", [g2.Gate2M3Session, g3.Gate3Aspect6Session])
def test_dynamic_session_pin(monkeypatch, session_type):
    monkeypatch.delenv(PIN_ENV, raising=False)
    monkeypatch.setattr(g3.m3hm, "PINNED_SERIAL_SHA256", PIN.upper())
    assert session_type(_test_channel=object()).expected_identity["serial_sha256"] == PIN
    monkeypatch.setenv(PIN_ENV, "0" * 64)
    for rejected in (PIN, "0" * 64):
        with pytest.raises(ValueError):
            session_type(expected_serial_sha256=rejected, _test_channel=object())


def _memory_session(session_type, channel):
    def open_mock(**kwargs):
        assert kwargs["expected_serial_sha256"] == PIN
        session = session_type(_test_channel=channel, **kwargs)
        assert session.expected_identity == {"model": "ILCE-7CM2", "serial_sha256": PIN}
        session.identity = session.expected_identity.copy()
        return session
    return open_mock


@pytest.mark.parametrize("platform,apply_op", [("win32", "stage-apply"), ("darwin", "apply")])
def test_opted_in_v2_cli_lifecycle(stock, offline_pin, tmp_path, monkeypatch, platform, apply_op):
    # The stock artifact has a placeholder pin. The simulated camera has its own nonzero pin.
    channel = MemoryChannel(stock)
    monkeypatch.setenv(PIN_ENV, PIN.upper())
    monkeypatch.setenv(UNLOCK, "1")
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(g2, "Gate2M3Session", _memory_session(g2.Gate2M3Session, channel))
    monkeypatch.setattr(g3, "Gate3Aspect6Session", _memory_session(g3.Gate3Aspect6Session, channel))
    for gate, op, phase in (
        (g2, "install", "rolled_back"), (g2, "status", "rolled_back"),
        (g3, "precheck", "rolled_back"), (g3, apply_op, "queued"),
        (g3, "status", "queued"), (g3, "stage-rollback", "recovering"),
        (g2, "uninstall", None),
    ):
        # Model completed cold boots between independent CLI invocations.
        if op == "stage-rollback":
            channel.files[STATE] = tx.state_bytes(channel.generation, tx.COMMITTED)
        if op == "uninstall":
            channel.files[STATE] = tx.state_bytes(channel.generation, tx.ROLLED_BACK)
            channel.files.pop(REV)
        out = tmp_path / gate.__name__ / op
        extra = ["--confirm-gate2-m3-only"] if gate is g2 else ["--confirm-gate2-passed", "--baseline-dir", str(STOCK)]
        if platform == "win32":
            extra.extend(["--guard-abi", "v2"])
        channel.writes.clear()
        assert gate.main(["--live", "--op", op, RISK, "--universal-dir", str(stock), *extra,
                          "--confirm-battery-over-50", "--confirm-firmware", "2.01",
                          "--output-dir", str(out)]) == 0
        raw = (out / ("m3_result.json" if gate is g2 else "a6_result.json")).read_text(encoding="utf-8")
        assert PIN not in raw.lower()
        report = json.loads(raw)
        assert report["ok"] and report["guard_abi"] == "v2" and report["tx_generation"] == channel.generation
        step = report["next_physical_step"]
        assert "aspect_tx_shim.elf" in step
        assert (usb.WINDOWS_POWER_CYCLE_NOTE in step) == (platform == "win32")
        if gate is g3:
            assert "73" in step and "71 个" not in step and "6 套" not in step
            if op == "status":
                assert not channel.writes
            else:
                assert report["result"]["files_verified"] == 73 and report["result"]["files_applied"] == 0
        if phase:
            assert tx.decode_state((out / "state.bin").read_bytes(), channel.generation)["phase"] == phase
    assert channel.files == {BOOT: (STOCK / "bootin.elf").read_bytes()}


def test_stability_read_only(monkeypatch):
    session = Mock(spec_set=["read_path"])
    targets = ("/usr/bin/bootin.elf", "/cp/cpapp-b.bin")
    session.read_path.side_effect = [b"boot", b"cp"] * 3
    ticks = iter([0, .1, 1, 1.2, 2, 2.3456789, 3, 3.1, 4, 4.2, 5, 5.4])
    monkeypatch.setattr(usb, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    assert usb.run_usb_stability_check(session) == {
        "ok": True, "read_only": True, "rounds": 3,
        "targets": {
            targets[0]: {"bytes": 4, "sha256": hashlib.sha256(b"boot").hexdigest(), "max_read_seconds": .345679},
            targets[1]: {"bytes": 2, "sha256": hashlib.sha256(b"cp").hexdigest(), "max_read_seconds": .4},
        },
    }
    assert session.mock_calls == [call.read_path(path, missing=False) for path in targets] * 3


def test_stability_stops_on_first_bad_read(monkeypatch):
    session = Mock(spec_set=["read_path"])
    session.read_path.side_effect = [b"abc", b"abd"]
    with pytest.raises(RuntimeError):
        usb.run_usb_stability_check(session, (BOOT,))
    assert session.read_path.call_count == 2
    session.read_path.side_effect = [b"abc"]
    monkeypatch.setattr(usb, "time", SimpleNamespace(monotonic=Mock(side_effect=[1., 3.])))
    with pytest.raises(TimeoutError):
        usb.run_usb_stability_check(session, (BOOT,), max_read_seconds=1.5)
    assert session.read_path.call_count == 3


def test_invalid_stability_inputs_do_no_io():
    session = Mock(spec_set=["read_path"])
    for rounds in (1, False, 2.0):
        with pytest.raises(ValueError):
            usb.run_usb_stability_check(session, rounds=rounds)
    for limit in (0, -1, float("inf"), float("nan")):
        with pytest.raises(ValueError):
            usb.run_usb_stability_check(session, max_read_seconds=limit)
    with pytest.raises(ValueError):
        usb.run_usb_stability_check(session, ())
    assert not session.mock_calls


def test_pmca_discovery_and_private_diagnostics(monkeypatch, tmp_path):
    monkeypatch.setattr(usb, "WORKSPACE", tmp_path)
    installed = tmp_path / "site-packages"
    (installed / "pmca").mkdir(parents=True)
    monkeypatch.setattr(sys, "path", [str(installed)])
    monkeypatch.delenv("A7C2_PMCA_PATH", raising=False)
    usb._ensure_vendor_on_path()
    assert sys.path == [str(installed)]
    assert usb.diagnose_host_environment("win32")["pmca"] == {
        "path_configured": False, "vendored_detected": False, "importable": True,
    }
    root = tmp_path / ".vendor"
    nested = root / "Sony-PMCA-RE"
    for path in (root, nested, tmp_path / "override"):
        (path / "pmca").mkdir(parents=True)
        configured = path.name == "override"
        if configured:
            monkeypatch.setenv("A7C2_PMCA_PATH", str(path))
        before = sys.path.copy()
        report = usb.diagnose_host_environment("win32")
        assert report["pmca"] == {"path_configured": configured, "vendored_detected": True, "importable": True}
        assert str(tmp_path) not in json.dumps(report) and before == sys.path
        assert "054C:096F" in usb.WINDOWS_POWER_CYCLE_NOTE
        assert usb.WINDOWS_POWER_CYCLE_NOTE in report["driver_guidance"]
        usb._ensure_vendor_on_path()
        usb._ensure_vendor_on_path()
        assert sys.path[0] == str(path.resolve()) and sys.path.count(sys.path[0]) == 1
    monkeypatch.setenv("A7C2_PMCA_PATH", str(tmp_path / "missing"))
    assert not usb.diagnose_host_environment()["pmca"]["importable"]
    with pytest.raises(ValueError):
        usb._ensure_vendor_on_path()


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_normal_return_timeout(monkeypatch, capsys, platform):
    fake = ModuleType("usb")
    fake.util, fake.core = SimpleNamespace(dispose_resources=Mock()), SimpleNamespace()
    for name, module in (("usb", fake), ("usb.util", fake.util), ("usb.core", fake.core)):
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(usb, "_service_exit", None)
    monkeypatch.setattr(usb, "wait_normal_return", Mock(return_value=False))
    session = usb.Gate1ReadOnlySession(_test_channel=object(), _test_camera=object())
    session._live_usb, session.auth, session.dev = True, Mock(), object()
    if platform == "win32":
        session.__exit__(None, None, None)
        assert session.normal_usb_returned is False
        assert session.recovery_notice == usb.WINDOWS_POWER_CYCLE_NOTE
        assert capsys.readouterr().out.strip() == usb.WINDOWS_POWER_CYCLE_NOTE
    else:
        with pytest.raises(RuntimeError, match="USB"):
            session.__exit__(None, None, None)
    fake.util.dispose_resources.assert_called_once_with(session.dev)
    session.auth.stop.assert_called_once_with()


def test_m3_ensure_live_device_enabled_opt_in(monkeypatch):
    monkeypatch.delenv(UNLOCK, raising=False)
    monkeypatch.delenv(PIN_ENV, raising=False)
    with pytest.raises(RuntimeError, match="M3_LIVE_DEVICE_ENABLED is False"):
        g3.m3hm.ensure_live_device_enabled()
    monkeypatch.setenv(UNLOCK, "1")
    monkeypatch.setenv(PIN_ENV, PIN)
    with pytest.raises(RuntimeError, match="M3_LIVE_DEVICE_ENABLED is False"):
        g3.m3hm.ensure_live_device_enabled()
    with pytest.raises(RuntimeError, match="M3_LIVE_DEVICE_ENABLED is False"):
        g3.m3hm.ensure_live_device_enabled(allow_universal_live_opt_in=True, serial_pin="0" * 64)
    with pytest.raises(RuntimeError, match="M3_LIVE_DEVICE_ENABLED is False"):
        g3.m3hm.ensure_live_device_enabled(allow_universal_live_opt_in=True, serial_pin="a" * 64)
    g3.m3hm.ensure_live_device_enabled(allow_universal_live_opt_in=True, serial_pin=PIN)
    monkeypatch.setenv(UNLOCK, "0")
    with pytest.raises(RuntimeError, match="M3_LIVE_DEVICE_ENABLED is False"):
        g3.m3hm.ensure_live_device_enabled(allow_universal_live_opt_in=True, serial_pin=PIN)


def test_live_usb_v2_session_opt_in_and_v1_blocked(stock, offline_pin, tmp_path, monkeypatch):
    channel = MemoryChannel(stock)
    monkeypatch.setenv(PIN_ENV, PIN)
    monkeypatch.delenv(UNLOCK, raising=False)

    # Without A7C2_UNLOCK_UNIVERSAL_LIVE=1, universal_live_opt_in is refused immediately.
    with pytest.raises(RuntimeError, match="Universal Gate 2 is offline only"):
        g2.Gate2M3Session(expected_serial_sha256=PIN, universal_live_opt_in=True, _test_channel=channel)

    monkeypatch.setenv(UNLOCK, "1")
    # Default session (without opt-in) still blocks _live_usb v2 operations.
    locked_g2 = g2.Gate2M3Session(expected_serial_sha256=PIN, _test_channel=channel)
    locked_g2._live_usb = True
    with pytest.raises(RuntimeError, match="Universal Gate 2 is offline only"):
        g2.run_gate2_op(locked_g2, "install", tmp_path / "locked_g2", universal_dir=stock, guard_abi="v2")
    locked_g3 = g3.Gate3Aspect6Session(expected_serial_sha256=PIN, _test_channel=channel)
    locked_g3._live_usb = True
    with pytest.raises(RuntimeError, match="Universal Gate 3 is offline only"):
        g3.run_gate3_op(locked_g3, "precheck", tmp_path / "locked_g3", universal_dir=stock,
                        baseline_dir=STOCK, guard_abi="v2")

    # Opted-in session STILL blocks v1 apply/stage-apply with exact refusal.
    unlocked_g3 = g3.Gate3Aspect6Session(
        expected_serial_sha256=PIN, universal_live_opt_in=True, _test_channel=channel,
    )
    unlocked_g3._live_usb = True
    for op in ("apply", "stage-apply"):
        with pytest.raises(RuntimeError) as exc:
            g3.run_gate3_op(unlocked_g3, op, tmp_path / f"v1_{op}", guard_abi="v1")
        assert str(exc.value) == RECOVERY

    # Opted-in sessions complete full v2 lifecycle even with _live_usb=True (one session per op, matching main()).
    for gate, op in (
        (g2, "install"), (g2, "status"),
        (g3, "precheck"), (g3, "stage-apply"),
        (g3, "status"), (g3, "stage-rollback"),
        (g2, "uninstall"),
    ):
        if op == "stage-rollback":
            channel.files[STATE] = tx.state_bytes(channel.generation, tx.COMMITTED)
        if op == "uninstall":
            channel.files[STATE] = tx.state_bytes(channel.generation, tx.ROLLED_BACK)
            channel.files.pop(REV)
        session_cls = g2.Gate2M3Session if gate is g2 else g3.Gate3Aspect6Session
        sess = session_cls(expected_serial_sha256=PIN, universal_live_opt_in=True, _test_channel=channel)
        sess._live_usb = True
        sess.identity = sess.expected_identity.copy()
        out = tmp_path / "live_v2" / gate.__name__ / op
        if gate is g2:
            rep = gate.run_gate2_op(sess, op, out, universal_dir=stock, guard_abi="v2")
        else:
            rep = gate.run_gate3_op(sess, op, out, universal_dir=stock, baseline_dir=STOCK, guard_abi="v2")
        assert rep["ok"] is True and rep["guard_abi"] == "v2"


def test_stock_zero_manifest_accepts_nonzero_pin_and_rejects_mismatched_real_pin(stock, tmp_path, monkeypatch):
    # Public repo default keeps static module pin at zeros while owner supplies nonzero env pin.
    # Also simulate fresh subprocess import where m3hm.PINNED_SERIAL_SHA256 == env_pin.
    monkeypatch.setenv(PIN_ENV, PIN)
    for mod_pin in ("0" * 64, PIN):
        monkeypatch.setattr(g3.m3hm, "PINNED_SERIAL_SHA256", mod_pin)
        info = g3.validate_gate3_guardrails(
            op="precheck", universal_dir=stock, baseline_dir=STOCK,
            guard_abi="v2", output_dir=tmp_path / f"stock_{mod_pin[:4]}", require_live_confirmations=False,
        )
        assert info["ok"] is True
    # A real nonzero backup serial digest mismatching the active pin must still be rejected.
    fake_base = tmp_path / "real_base"
    (fake_base / "original").mkdir(parents=True)
    real_pin = hashlib.sha256(b"other camera").hexdigest()
    (fake_base / "gate1_manifest.json").write_text(
        json.dumps({"identity": {"serial_sha256": real_pin}}), encoding="utf-8",
    )
    doc = {"live_device_enabled": False, "file_count": tx.FILES, "profile": "custom_201",
           "camera": {"model": "ILCE-7CM2", "firmware_version": "2.01", "serial_sha256": real_pin}}
    with pytest.raises(ValueError, match="serial pin mismatch"):
        g3.a6hm._check_identity(doc, "custom_201", fake_base / "original")
