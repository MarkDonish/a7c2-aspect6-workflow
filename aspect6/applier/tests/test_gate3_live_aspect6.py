"""Offline Gate 3 transport, artifact, lifecycle, and forensic checks."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]
TOOLS = ROOT / "aspect6/applier/tools"
sys.path.insert(0, str(TOOLS))

import gate3_live_aspect6 as g3  # noqa: E402

ac, at, hm, gmt = g3.ac, g3.at, g3.m3hm, g3.gmt


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeChannel:
    """Jiritsu protocol plus a simulated worker; no camera or USB dependency."""

    def __init__(self):
        self.files = {
            "/usr/bin/bootin.elf": hm.BOOTIN_SHIM_PATH.read_bytes(),
            "/usr/bin/bootin.real.elf": (hm.GATE1_FULL_PRIMARY / "original/bootin.elf").read_bytes(),
            g3.GUARD_STATE_CAMERA_PATH: at.GuardState().to_bytes(),
        }
        self.selected = None
        self.commands = []
        self.stages = []
        self.reads = []
        self.corrupt_readback = None
        self.corrupt_result = False
        self.auto_unlink = True
        self.result_changes = {}

    def sendSenserPacket(self, func, data):
        assert func == 0x40
        category, cmd = struct.unpack_from("<HH", data)
        assert category == 0x1001
        body = data[4:]
        self.commands.append(cmd)
        if cmd == 15:
            self.selected = body[1:-1].decode("ascii").removeprefix("/tmp/jiritsu/../..")
            return 0, struct.pack("<I", 0)
        path = self.selected
        if cmd == 17:
            self.reads.append(path)
            if path not in self.files:
                return 0, struct.pack("<I", gmt.JIRITSU_ERR_NOT_FOUND)
            value = self.files[path]
            if path == self.corrupt_readback:
                value += b"corrupted"
            return 0, struct.pack("<I", 0) + value
        if cmd == 16:
            assert body.startswith(b"\x00\xff\x00")
            self.files[path] = body[3:]
            self.stages.append(path.rsplit("/", 1)[-1])
            if path == "/tmp/jiritsu/libJit.so":
                self.worker()
            return 0, struct.pack("<I", 0)
        if cmd == 18:
            assert body == b"\x00\xff"
            self.files.pop(path)
            return 0, struct.pack("<I", 0)
        raise AssertionError(cmd)

    def worker(self):
        if self.auto_unlink:
            self.files.pop("/tmp/jiritsu/libJit.so")
        req = ac.unpack_a6_request(self.files["/tmp/jiritsu/a7c2_a6.req"])
        assert not req["flags"] & ac.A6_REQ_FLAG_ALLOW_MISSING_WBI
        staging = req["op"] == ac.A6_OP_STAGE_EARLY_BOOT
        rollback_stage = req["op"] == ac.A6_OP_STAGE_ROLLBACK
        ard = self.files.pop("/tmp/jiritsu/a7c2_a6.ard")
        assert digest(ard) == req["ard_sha256"]
        if rollback_stage:
            assert "/tmp/jiritsu/a7c2_a6.afd" not in self.files
            assert "/tmp/jiritsu/a7c2_a6.fard" not in self.files
            assert req["afd_size"] == 0 and req["afd_sha256"] == "00" * 32
            count = len(at.parse_ard(ard)["files"])
        else:
            afd = self.files.pop("/tmp/jiritsu/a7c2_a6.fard" if staging else "/tmp/jiritsu/a7c2_a6.afd")
            assert digest(afd) == req["afd_sha256"]
            count = len((at.parse_ard(afd) if staging else ac.parse_afd(afd))["files"])
        flags = (ac.A6_RES_FLAG_PRELOAD_ABSENT | ac.A6_RES_FLAG_JBUSY_ABSENT |
                 ac.A6_RES_FLAG_USR_RO_INITIAL | ac.A6_RES_FLAG_USR_RO_FINAL |
                 ac.A6_RES_FLAG_M3_GUARD_VERIFIED)
        applied = already = verified = 0
        if staging:
            self.files[g3.GUARD_ROLLBACK_ARD_CAMERA_PATH] = ard
            self.files[g3.GUARD_FORWARD_ARD_CAMERA_PATH] = afd
            state = at.GuardState.from_bytes(req["armed_state_payload"])
            self.files[g3.GUARD_STATE_CAMERA_PATH] = state.to_bytes()
            flags |= (ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED | ac.A6_RES_FLAG_STATE_ARMED |
                      ac.A6_RES_FLAG_ALL_FILES_VERIFIED | ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED)
            if req["flags"] & ac.A6_REQ_FLAG_WBI_DROP:
                flags |= ac.A6_RES_FLAG_WBI_DROPPED
            if req["flags"] & ac.A6_REQ_FLAG_ALLOW_ALREADY_APPLIED:
                applied, already = 1, 1
            else:
                applied = 2
            verified = count
        elif rollback_stage:
            self.files[g3.GUARD_ROLLBACK_ARD_CAMERA_PATH] = ard
            self.files.pop(g3.GUARD_FORWARD_ARD_CAMERA_PATH, None)
            state = at.GuardState.from_bytes(req["armed_state_payload"])
            self.files[g3.GUARD_STATE_CAMERA_PATH] = state.to_bytes()
            flags |= (ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED | ac.A6_RES_FLAG_STATE_ARMED |
                      ac.A6_RES_FLAG_ALL_FILES_VERIFIED)
            if req["flags"] & ac.A6_REQ_FLAG_WBI_DROP:
                flags |= ac.A6_RES_FLAG_WBI_DROPPED
            cur_mode = at.GuardState.from_bytes(self.files[g3.GUARD_STATE_CAMERA_PATH]).mode
            applied, already = (2, 0) if cur_mode == at.MODE_FLASH_DELTA else (0, 2)
            verified = count
        result = dict(op=req["op"], nonce=req["nonce"], parent_pid=100, child_pid=101,
                      euid=0, flags=flags, files_total=count, files_applied=applied,
                      files_already_applied=already, files_verified=verified,
                      bootin_sha256=hm.EXPECTED_BOOTIN_SHIM_SHA256,
                      bootin_real_sha256=hm.STOCK_BOOTIN_SHA256,
                      rollback_ard_sha256=digest(ard) if (staging or rollback_stage) else None,
                      wbi_mode_after="0" if flags & ac.A6_RES_FLAG_WBI_DROPPED else "2")
        result.update(self.result_changes)
        raw = ac.pack_a6_result(**result)
        self.files["/tmp/jiritsu/a7c2_a6.res"] = raw[:-1] + bytes([raw[-1] ^ 1]) if self.corrupt_result else raw

    def cold_boot_health_commit(self):
        state = at.GuardState.from_bytes(self.files[g3.GUARD_STATE_CAMERA_PATH])
        assert state.boot_pending == 0 and state.health_delay_sec == 25 and state.flags & at.FLAG_PENDING_FORWARD
        self.files.pop(g3.GUARD_FORWARD_ARD_CAMERA_PATH)
        state.flags &= ~at.FLAG_PENDING_FORWARD
        state.last_event = at.EVENT_HEALTH_OK
        state.boot_count += 1
        self.files[g3.GUARD_STATE_CAMERA_PATH] = state.to_bytes()


def session(channel=None):
    channel = channel or FakeChannel()
    return g3.Gate3Aspect6Session(_test_channel=channel), channel


def read_result(path):
    return json.loads((path / "a6_result.json").read_text())


def test_zero_usb_imports_and_real_dry_run():
    proc = subprocess.run([sys.executable, "-c", (
        "import sys;sys.path.insert(0,'aspect6/applier/tools');import gate3_live_aspect6;"
        "assert not any(x.startswith(('usb','pmca')) for x in sys.modules)"
    )], cwd=ROOT, text=True, capture_output=True)
    assert proc.returncode == 0, proc.stderr
    proc = subprocess.run([sys.executable, str(TOOLS / "gate3_live_aspect6.py"), "--dry-run"],
                          cwd=ROOT, text=True, capture_output=True)
    assert proc.returncode == 0, proc.stderr
    assert "USB/PMCA Modules Loaded" in proc.stdout and "False" in proc.stdout
    info = g3.validate_gate3_guardrails(require_live_confirmations=False)
    assert info["file_count"] == 73
    budgets = info["op_stage_budgets_bytes"]
    assert budgets["apply"] == budgets["stage-apply"]
    assert max(budgets.values()) <= 128 * 1024 and budgets["status"] == 0
    assert budgets["apply"] == info["worker"]["bytes"] + ac.A6_REQ_SIZE + info["forward_ard_bytes"] + info["ard_bytes"]
    assert info["total_session_write_bytes"] < 1048576


@pytest.mark.parametrize("module,name", [
    (gmt, "CAMERA_WRITE_ENABLED"), (hm, "M3_LIVE_DEVICE_ENABLED"),
    (g3.a6hm, "ASPECT6_LIVE_DEVICE_ENABLED"), (g3.b6, "ASPECT6_LIVE_DEVICE_ENABLED"),
])
def test_all_module_locks_fail_closed(monkeypatch, module, name):
    monkeypatch.setattr(module, name, True)
    with pytest.raises(RuntimeError, match="False"):
        g3.validate_gate3_guardrails(require_live_confirmations=False)


def test_spec_and_confirmation_gates(tmp_path):
    spec = tmp_path / "spec.json"
    spec.write_text('{"live_device_enabled":true}')
    with pytest.raises(RuntimeError, match="live_device_enabled"):
        g3.validate_gate3_guardrails(aspect6_spec_path=spec, require_live_confirmations=False)
    good = dict(op="precheck", confirm_gate2_passed=True, confirm_battery_over_50=True,
                confirm_firmware="2.01", output_dir=tmp_path / "out")
    for name, value in [("confirm_gate2_passed", False), ("confirm_battery_over_50", False),
                        ("confirm_firmware", "2.00"), ("op", None), ("output_dir", None),
                        ("poll_timeout", 0), ("poll_timeout", float("nan"))]:
        with pytest.raises(ValueError):
            g3.validate_gate3_guardrails(**(good | {name: value}))
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "existing").write_text("preserve")
    with pytest.raises(ValueError, match="空"):
        g3.validate_gate3_guardrails(**good)


@pytest.mark.parametrize("field,value", [
    ("bytes", 32769), ("sha256", "0" * 64), ("dt_needed", ["libc.so"]),
    ("undef_syms", ["f"]), ("rela_count", 1),
])
def test_worker_manifest_rejections(tmp_path, field, value):
    doc = json.loads(g3.DEFAULT_APPLIER_MANIFEST_PATH.read_text())
    doc["aspect6_apply_worker_so"][field] = value
    manifest = tmp_path / "worker.json"
    manifest.write_text(json.dumps(doc))
    with pytest.raises(ValueError):
        g3.validate_gate3_guardrails(manifest_path=manifest, require_live_confirmations=False)


def test_tampered_artifacts_rejected(tmp_path):
    for name, original, arg in [("shim", hm.BOOTIN_SHIM_PATH, "bootin_shim_path"),
                                ("afd", g3.DEFAULT_AFD_PATH, "afd_path"),
                                ("forward_ard", g3.DEFAULT_FORWARD_ARD_PATH, "forward_ard_path"),
                                ("ard", g3.DEFAULT_ARD_PATH, "ard_path")]:
        modified = tmp_path / name
        data = original.read_bytes()
        modified.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with pytest.raises((ValueError, RuntimeError)):
            g3.validate_gate3_guardrails(**{arg: modified}, require_live_confirmations=False)


@pytest.mark.parametrize("state", [None, b"bad", at.GuardState(mode=at.MODE_SD_BIND).to_bytes(),
                                    at.GuardState(mode=at.MODE_DISABLED, boot_pending=1).to_bytes(),
                                    at.GuardState(mode=at.MODE_DISABLED, flags=at.FLAG_PENDING_FORWARD).to_bytes(),
                                    at.GuardState(mode=at.MODE_FLASH_DELTA).to_bytes()])
def test_preflight_rejects_noninactive_state_and_persists(tmp_path, state):
    s, channel = session()
    if state is None:
        channel.files.pop(g3.GUARD_STATE_CAMERA_PATH)
    else:
        channel.files[g3.GUARD_STATE_CAMERA_PATH] = state
    with pytest.raises(RuntimeError):
        g3.run_gate3_op(s, "apply", tmp_path / "out")
    assert channel.stages == []
    report = json.loads((tmp_path / "out/guard_state_readback.json").read_text())
    assert report["aborted_precheck"] is True


@pytest.mark.parametrize("path", ["/usr/bin/bootin.elf", "/usr/bin/bootin.real.elf",
                                   "/etc/ld.so.preload", "/tmp/jbusy", "/tmp/jiritsu/libJit.so"])
def test_preflight_rejects_bad_bootins_and_busy_files(tmp_path, path):
    s, channel = session()
    channel.files[path] = b"unexpected"
    with pytest.raises(RuntimeError):
        g3.run_gate3_op(s, "precheck", tmp_path / "out")
    assert channel.stages == []
    assert (tmp_path / "out/guard_state_readback.json").exists()
    assert channel.files[path] == b"unexpected"


def test_precheck_apply_cold_boot_status_lifecycle(tmp_path):
    s, channel = session()
    pre = g3.run_gate3_op(s, "precheck", tmp_path / "pre")
    assert pre["ok"] and pre["result"]["files_total"] == 73
    assert channel.stages == ["a7c2_a6.afd", "a7c2_a6.ard", "a7c2_a6.req", "libJit.so"]
    assert all("/tmp/jiritsu/" + name not in channel.files for name in ac.A6_TEMP_ALLOWLIST)
    s.staged_bytes_total = 0  # separate USB session for the next operation
    channel.stages.clear()
    applied = g3.run_gate3_op(s, "apply", tmp_path / "apply")
    assert applied["ok"] and applied["result"]["files_verified"] == 73
    assert applied["result"]["files_applied"] == 2
    assert channel.stages == ["a7c2_a6.fard", "a7c2_a6.ard", "a7c2_a6.req", "libJit.so"]
    assert "60" in applied["next_physical_step"] and "电池" in applied["next_physical_step"]
    assert all((tmp_path / "apply" / n).exists() for n in
               ("raw_a6_result.bin", "state.bin", "guard_state_readback.json", "a6_result.md", "a6_result.json"))
    channel.cold_boot_health_commit()
    channel.commands.clear()
    channel.stages.clear()
    status = g3.run_gate3_op(s, "status", tmp_path / "status")
    assert status["staged_bytes_total"] == 0 and not channel.stages
    assert set(channel.commands) <= {15, 17}
    assert status["readback"]["after"]["guard_state"]["decoded"]["last_event"] == at.EVENT_HEALTH_OK


def test_allow_already_applied_and_no_wbi_drop(tmp_path):
    s, channel = session()
    channel.files[g3.GUARD_STATE_CAMERA_PATH] = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1).to_bytes()
    with pytest.raises(ValueError, match="WBI drop"):
        g3.run_gate3_op(s, "apply", tmp_path / "no_wbi", allow_already_applied=True, wbi_drop=False)
    with pytest.raises(RuntimeError, match="preflight GuardState"):
        g3.run_gate3_op(s, "apply", tmp_path / "pending", allow_already_applied=True)
    channel.files[g3.GUARD_STATE_CAMERA_PATH] = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=0, last_event=at.EVENT_HEALTH_OK,
    ).to_bytes()
    upgraded = g3.run_gate3_op(s, "apply", tmp_path / "upgrade", allow_already_applied=True)
    assert upgraded["ok"] and upgraded["result"]["files_applied"] == 1
    assert upgraded["result"]["files_already_applied"] == 1


def test_corrupt_afd_readback_stops_before_worker_and_cleans(tmp_path):
    s, channel = session()
    channel.corrupt_readback = "/tmp/jiritsu/a7c2_a6.fard"
    with pytest.raises(RuntimeError, match="readback|读回|SHA"):
        g3.run_gate3_op(s, "apply", tmp_path / "out")
    assert "libJit.so" not in channel.stages
    assert all("/tmp/jiritsu/" + name not in channel.files for name in ac.A6_TEMP_ALLOWLIST)


def test_missing_self_unlink_is_failure_and_cleanup(tmp_path):
    s, channel = session()
    channel.auto_unlink = False
    with pytest.raises(RuntimeError, match="unlink|libJit"):
        g3.run_gate3_op(s, "precheck", tmp_path / "out")
    assert all("/tmp/jiritsu/" + name not in channel.files for name in ac.A6_TEMP_ALLOWLIST)


@pytest.mark.parametrize("result_changes", [
    {"status_rc": -1}, {"step_failed": 2}, {"failed_file_index": 3},
    {"files_total": 72}, {"files_applied": 1}, {"files_applied": 0}, {"files_verified": 72},
    {"flags": 0}, {"wbi_mode_after": "2"}, {"unlink_rc": -1}, {"euid": 1},
])
def test_post_invariant_errors_persist_all_evidence(tmp_path, result_changes):
    s, channel = session()
    channel.result_changes = result_changes
    with pytest.raises(RuntimeError):
        g3.run_gate3_op(s, "apply", tmp_path / "out")
    out = tmp_path / "out"
    assert all((out / n).exists() for n in ("raw_a6_result.bin", "state.bin",
               "guard_state_readback.json", "a6_result.md", "a6_result.json"))
    report = read_result(out)
    assert report["ok"] is False and report["assertion_error"]


def test_crc_error_preserves_all_forensic_evidence(tmp_path):
    s, channel = session()
    channel.corrupt_result = True
    with pytest.raises(ValueError, match="CRC"):
        g3.run_gate3_op(s, "precheck", tmp_path / "out")
    out = tmp_path / "out"
    assert (out / "raw_a6_result.bin").stat().st_size == ac.A6_RES_SIZE
    assert all((out / n).exists() for n in ("state.bin", "guard_state_readback.json", "a6_result.md", "a6_result.json"))
    assert read_result(out)["ok"] is False


def test_status_is_read_only_and_records_guard_files(tmp_path):
    s, channel = session()
    channel.files[g3.GUARD_RESCUE_ONCE_CAMERA_PATH] = b"rescue"
    channel.files[g3.GUARD_SEN_ARMED_CAMERA_PATH] = b"armed"
    result = g3.run_gate3_op(s, "status", tmp_path / "out")
    assert set(channel.commands) <= {15, 17}
    after = result["readback"]["after"]
    assert after["rescue_once"]["present"] and after["sen_armed"]["present"]
    assert result["staged_bytes_total"] == 0


def test_stage_rollback_budgets_and_lifecycle(tmp_path):
    info = g3.validate_gate3_guardrails(require_live_confirmations=False)
    budgets = info["op_stage_budgets_bytes"]
    assert budgets["stage-rollback"] == info["worker"]["bytes"] + ac.A6_REQ_SIZE + info["ard_bytes"]
    assert budgets["stage-rollback"] < budgets["stage-apply"] <= 128 * 1024

    for bad_state in (None, b"bad", at.GuardState(mode=at.MODE_SD_BIND).to_bytes(),
                      at.GuardState(mode=at.MODE_RESCUE_FORCE).to_bytes()):
        s, channel = session()
        if bad_state is None:
            channel.files.pop(g3.GUARD_STATE_CAMERA_PATH)
        else:
            channel.files[g3.GUARD_STATE_CAMERA_PATH] = bad_state
        with pytest.raises(RuntimeError, match="preflight"):
            g3.run_gate3_op(s, "stage-rollback", tmp_path / f"bad_{id(bad_state)}")
        assert channel.stages == []

    # Reject --no-wbi-drop on stage-rollback
    s, _ = session()
    with pytest.raises(ValueError, match="WBI drop"):
        g3.run_gate3_op(s, "stage-rollback", tmp_path / "no_wbi", wbi_drop=False)

    # Committed FLASH_DELTA (boot_pending=0, EVENT_HEALTH_OK) + stale forward.ard1 -> stage-rollback
    for idx, st in enumerate((
        at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0, flags=at.FLAG_WBI_DROP,
                      health_delay_sec=25, last_event=at.EVENT_HEALTH_OK).to_bytes(),
        at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP,
                      health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH).to_bytes(),
        at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0,
                      flags=at.FLAG_WBI_DROP | at.FLAG_PENDING_FORWARD,
                      health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH).to_bytes(),
    )):
        s, channel = session()
        channel.files[g3.GUARD_STATE_CAMERA_PATH] = st
        channel.files[g3.GUARD_FORWARD_ARD_CAMERA_PATH] = b"stale_fwd"
        rb = g3.run_gate3_op(s, "stage-rollback", tmp_path / f"rb_{idx}")
        assert rb["ok"] is True
        assert channel.stages == ["a7c2_a6.ard", "a7c2_a6.req", "libJit.so"]
        assert g3.GUARD_FORWARD_ARD_CAMERA_PATH not in channel.files
        dec = rb["readback"]["after"]["guard_state"]["decoded"]
        assert dec["mode"] == at.MODE_FLASH_DELTA and dec["boot_pending"] == 1
        assert dec["last_event"] == at.EVENT_ARMED_FLASH and not (dec["flags"] & at.FLAG_PENDING_FORWARD)


def test_relocated_bundle_requires_verified_master(tmp_path):
    relocated = tmp_path / "copy.afd1"
    relocated.write_bytes(g3.DEFAULT_AFD_PATH.read_bytes())
    master = tmp_path / "master.json"
    doc = json.loads(g3.DEFAULT_MASTER_MANIFEST_PATH.read_bytes())
    doc["rollback_ard1"]["sha256"] = "00" * 32
    master.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="master"):
        g3._bundle(relocated, g3.DEFAULT_ARD_PATH, master, g3.DEFAULT_FORWARD_ARD_PATH)


def test_exact_bytes_roundtrip_grow_shrink_and_corrupt_inverse():
    before, after = b"ABC", b"AXCY"
    sha = lambda data: hashlib.sha256(data).digest()
    forward = dict(target_path="/usr/test", expected_before_size=3, expected_before_sha256=sha(before),
                   target_after_size=4, expected_after_sha256=sha(after), chunks=[(1, b"X"), (3, b"Y")])
    reverse = dict(orig_size=3, orig_sha256=sha(before), chunks=[(1, b"B")])
    image = bytearray(before)
    g3._verify_roundtrip(image, forward, reverse)
    assert bytes(image) == before
    with pytest.raises(ValueError, match="SHA-256"):
        g3._verify_roundtrip(image, forward, dict(reverse, chunks=[(1, b"Z")]))


def test_status_cleanup_refused_before_any_io(tmp_path):
    with pytest.raises(ValueError, match="read-only"):
        g3.run_gate3_op(object(), "status", tmp_path / "unused", cleanup_temps=True)
    assert not (tmp_path / "unused").exists()
