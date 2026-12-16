"""Offline universal builds and Gate 2/3 ABI checks. All session data stays in memory."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import zlib

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "aspect6/applier/tools"))
sys.path.insert(0, str(ROOT))

import gate3_live_aspect6 as g3  # noqa: E402
import aspect_transaction as tx  # noqa: E402
from aspect6.tools import build_universal  # noqa: E402

g2, hm, ac = g3.g2, g3.m3hm, g3.ac
mc = g2.mc
STOCK = ROOT / "backups/stock_201_20261028/original"


@pytest.fixture
def offline_pin(monkeypatch):
    """Isolate zero-serial test artifacts from any personal pin used by the legacy backup tests."""
    monkeypatch.setattr(hm, "PINNED_SERIAL_SHA256", "0" * 64)


@pytest.fixture(scope="module")
def stock(tmp_path_factory):
    out = tmp_path_factory.mktemp("uni_stock")
    summary = build_universal.run_universal_build(STOCK, out, profile="stock_201")
    assert summary["status"] == "PASS" and summary["resolved_profile"] == "stock_201"
    return out


def test_windows_verified_write(tmp_path, monkeypatch):
    dst = tmp_path / "state.bin"
    real_open, real_fsync = os.open, os.fsync
    syncs = []

    def file_only(path, *args, **kwargs):
        assert not os.path.isdir(path), "Windows cannot open a directory for fsync"
        return real_open(path, *args, **kwargs)

    def sync(fd):
        syncs.append(fd)
        real_fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "name", "nt")
        patch.setattr(os, "open", file_only)
        patch.setattr(os, "fsync", sync)
        g2._write_verified(dst, b"verified")
    assert dst.read_bytes() == b"verified" and len(syncs) == 1
    assert list(tmp_path.iterdir()) == [dst]


def test_locks_and_refusal_before_session(monkeypatch):
    assert hm.M3_LIVE_DEVICE_ENABLED is g3.gmt.CAMERA_WRITE_ENABLED is False
    assert g3.a6hm.ASPECT6_LIVE_DEVICE_ENABLED is g3.b6.ASPECT6_LIVE_DEVICE_ENABLED is False
    assert json.loads(g2.DEFAULT_ASPECT6_SPEC_PATH.read_text(encoding="utf-8"))["live_device_enabled"] is False
    monkeypatch.setattr(g3, "Gate3Aspect6Session", lambda: pytest.fail("opened a session"))
    for op in ("apply", "stage-apply"):
        with pytest.raises(RuntimeError, match="^Offline review candidate: pre-Linux recovery has not been verified$"):
            g3.main(["--live", "--op", op, "--universal-dir", "unused"])


def test_stock_dry_runs(stock, capsys, offline_pin):
    args = ["--dry-run", "--universal-dir", str(stock)]
    assert g2.main(args) == 0
    assert g3.main([*args, "--baseline-dir", str(STOCK)]) == 0
    output = capsys.readouterr().out
    assert "aspect_tx_shim.elf" in output and "files=73" in output
    info = g3.validate_gate3_guardrails(universal_dir=stock, require_live_confirmations=False)
    assert info["guard_abi"] == "v2" and info["resolved_profile"] == "stock_201"
    base = info["worker"]["bytes"] + ac.A6_REQ_V2_SIZE + info["ard_bytes"]
    pair = base + info["forward_ard_bytes"]
    assert info["op_stage_budgets_bytes"] == {
        "status": 0, "precheck": pair, "apply": pair, "stage-apply": pair, "stage-rollback": base,
    }
    assert pair <= 131072 and info["total_session_write_bytes"] < 1048576
    ledger = info["v2_logical_write_budget"]["bytes_by_component"]
    assert ledger["request"] == 244 and ledger["worker_result"] == 228
    assert ledger["state_records"] == tx.STATE.size * info["v2_logical_write_budget"]["maximum_state_writes"]
    assert sum(ledger.values()) == info["total_session_write_bytes"]
    print(f"Stock gate3 worker={info['worker']['bytes']} forward={info['forward_ard_bytes']} "
          f"rollback={info['ard_bytes']} pair={pair} rollback_stage={base} "
          f"logical_upper={info['total_session_write_bytes']} shim={info['bootin_shim']['bytes']}")
    with pytest.raises(ValueError, match="v2 aspect_tx_shim does not use v1 64B drill"):
        g2.main([*args, "--op", "arm-drill"])


def test_custom_roundtrip(tmp_path, offline_pin):
    original = shutil.copytree(STOCK, tmp_path / "original")
    # ELF identification padding, outside the header fields and all patched spans.
    with (original / "appFw.so").open("r+b") as stream:
        stream.seek(15)
        marker = bytes([stream.read(1)[0] ^ 1])
        stream.seek(15)
        stream.write(marker)
    out = tmp_path / "uni_custom"
    summary = build_universal.run_universal_build(original, out, profile="custom_201", official_dir=STOCK)
    assert summary["status"] == "PASS" and summary["resolved_profile"] == "custom_201"
    assert summary["conflicts"] == [] and summary["host_roundtrip"]["rollback_sha256_match"] == 73
    with (out / "bundle/fs/usr/lib/appFw.so").open("rb") as stream:
        stream.seek(15)
        assert stream.read(1) == marker
    args = ["--dry-run", "--universal-dir", str(out), "--guard-abi", "v2"]
    assert g2.main(args) == 0
    assert g3.main([*args, "--baseline-dir", str(original), "--profile", "custom_201"]) == 0
    with pytest.raises(ValueError, match="baseline-dir"):
        g3.main(args)
    with pytest.raises(ValueError, match="preimage|baseline"):
        g3.main([*args, "--baseline-dir", str(STOCK)])
    result = g3.a6hm.build_live_forward_bundle(profile="custom_201", baseline_dir=original, bundle_dir=out / "bundle")
    assert result["host_roundtrip_73_verified"] and result["host_ard_roundtrip_73_verified"]
    assert result["v2_transaction"]["generation"] == summary["tx_generation"]
    assert g3.main([*args, "--baseline-dir", str(original)]) == 0


def test_dev_profile_default_baseline(tmp_path):
    profile = "dev_custom_looks_201"
    source = g3.a6hm.resolve_baseline(profile, None)
    with tempfile.TemporaryDirectory(dir=tmp_path) as scratch:
        out = Path(scratch) / "uni_dev"
        summary = build_universal.run_universal_build(source, out, profile=profile, official_dir=STOCK)
        assert summary["status"] == "PASS"
        assert g3.main(["--dry-run", "--universal-dir", str(out), "--profile", profile]) == 0


def test_zero_argument_builder_in_scratch(tmp_path, monkeypatch):
    # Keep the original output tree and the rebuilt worker strictly read-only.
    builder = g3.a6hm
    with tempfile.TemporaryDirectory(dir=tmp_path) as scratch:
        bundle = Path(scratch) / "bundle"
        shutil.copytree(g3.b6.FS_DIR, bundle / "fs")
        for source in (g3.DEFAULT_MASTER_MANIFEST_PATH, g3.DEFAULT_ARD_PATH):
            shutil.copyfile(source, bundle / source.name)
        monkeypatch.setattr(g3.b6, "OUT_DIR", bundle)
        worker = json.loads(g3.DEFAULT_APPLIER_MANIFEST_PATH.read_text(encoding="utf-8"))
        monkeypatch.setattr(builder.baw, "build", lambda: worker)
        result = builder.build_live_forward_bundle()
        assert result["host_roundtrip_73_verified"] and result["host_ard_roundtrip_73_verified"]
        assert result["afd_sha256"] == digest(g3.DEFAULT_AFD_PATH.read_bytes())
        assert result["forward_ard_sha256"] == digest(g3.DEFAULT_FORWARD_ARD_PATH.read_bytes())


def test_abi_and_profile_mismatch(stock):
    for gate in (g2, g3):
        with pytest.raises(ValueError, match="universal-dir"):
            gate.main(["--dry-run", "--guard-abi", "v2"])
        with pytest.raises(ValueError, match="v2 guard"):
            gate.main(["--dry-run", "--guard-abi", "v1", "--universal-dir", str(stock)])
    with pytest.raises(ValueError, match="profile"):
        g3.main(["--universal-dir", str(stock), "--profile", "custom_201"])


def test_serial_pin_required_when_configured(stock, monkeypatch):
    monkeypatch.setattr(hm, "PINNED_SERIAL_SHA256", digest(b"unrelated test identity"))
    with pytest.raises(ValueError, match="master"):
        g3.main(["--dry-run", "--universal-dir", str(stock)])


@pytest.mark.parametrize("part,key,bad", [
    ("guard/aspect_tx_build_manifest.json", "elf_bytes", 32769),
    ("guard/aspect_tx_build_manifest.json", "simd_insn_count", 1),
    ("guard/aspect_tx_build_manifest.json", "armv81_plus_insn_count", 1),
    ("guard/aspect_tx_build_manifest.json", "elf_sha256", "f" * 64),
    ("universal_build_summary.json", "tx_generation", "f" * 64),
    ("bundle/aspect6_master_manifest.json", "tx_generation", "f" * 64),
    ("bundle/aspect6_master_manifest.json", "file_count", 72),
    ("bundle/aspect6_master_manifest.json", "live_device_enabled", True),
    ("bundle/aspect6_master_manifest.json", "camera.model", "another model"),
    ("bundle/aspect6_master_manifest.json", "camera.firmware_version", "2.00"),
])
def test_manifest_rejections(stock, tmp_path, offline_pin, part, key, bad):
    shutil.copyfile(stock / "universal_build_summary.json", tmp_path / "universal_build_summary.json")
    shutil.copytree(stock / "guard", tmp_path / "guard")
    shutil.copytree(stock / "bundle", tmp_path / "bundle", ignore=shutil.ignore_patterns("fs"))
    path = tmp_path / part
    doc = json.loads(path.read_text(encoding="utf-8"))
    if key.startswith("camera."):
        doc["camera"][key.split(".")[1]] = bad
    else:
        doc[key] = bad
    path.write_text(json.dumps(doc), encoding="utf-8", newline="\n")
    if part.startswith("guard/"):
        # Keep the duplicate manifest in sync to test each independent guard.
        summary = tmp_path / "universal_build_summary.json"
        data = json.loads(summary.read_text(encoding="utf-8"))
        data["shim"] = doc
        summary.write_text(json.dumps(data), encoding="utf-8", newline="\n")
    gate = g3 if part.startswith("bundle/") else g2
    with pytest.raises(ValueError, match="master|shim|tx_generation"):
        gate.main(["--dry-run", "--universal-dir", str(tmp_path)])


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


BOOT = "/usr/bin/bootin.elf"
REAL = "/usr/bin/bootin.real.elf"
STATE = g2.GUARD_STATE_CAMERA_PATH
FWD = g3.GUARD_FORWARD_ARD_CAMERA_PATH
REV = g3.GUARD_ROLLBACK_ARD_CAMERA_PATH
TEMP = g3.TEMP_PREFIX


class MemoryChannel:
    """Model the two workers' visible files without running worker code or opening any device."""

    def __init__(self, stock):
        self.shim = (stock / "guard/aspect_tx_shim.elf").read_bytes()
        self.generation = json.loads((stock / "universal_build_summary.json").read_text(encoding="utf-8"))["tx_generation"]
        self.files = {BOOT: (STOCK / "bootin.elf").read_bytes()}
        self.writes = []
        self.applied = 0

    def sendSenserPacket(self, func, data):
        category, cmd = struct.unpack_from("<HH", data)
        assert func == 0x40 and category == 0x1001
        if cmd == 15:
            self.path = data[5:-1].decode("ascii").removeprefix(TEMP + "../..")
        elif cmd == 17:
            if self.path not in self.files:
                return 0, struct.pack("<I", g3.gmt.JIRITSU_ERR_NOT_FOUND)
            return 0, bytes(4) + self.files[self.path]
        elif cmd == 18:
            self.files.pop(self.path)
        else:
            assert cmd == 16 and self.path.startswith(TEMP)
            self.writes.append(self.path.removeprefix(TEMP))
            self.files[self.path] = data[7:]
            if self.path == TEMP + "libJit.so":
                self.files.pop(self.path)
                if TEMP + "a7c2_m3.req" in self.files:
                    self.m3()
                else:
                    self.a6()
        return 0, bytes(4)

    def check_images(self, req):
        assert req["version"] == 2
        assert req["expected_shim_sha256"] == digest(self.shim)
        assert req["expected_stock_bootin_sha256"] == hm.STOCK_BOOTIN_SHA256

    def m3(self):
        req = mc.unpack_m3_request_v2(self.files[TEMP + "a7c2_m3.req"])
        self.check_images(req)
        flags = mc.M3_RES_FLAG_PRELOAD_ABSENT | mc.M3_RES_FLAG_JBUSY_ABSENT | mc.M3_RES_FLAG_USR_RO_VERIFIED
        if req["flags"] & mc.M3_REQ_FLAG_WBI_DROP:
            flags |= mc.M3_RES_FLAG_WBI_DROPPED
        if req["op"] == mc.M3_OP_INSTALL_GUARD:
            assert req["state_payload"] == tx.state_bytes(self.generation, tx.ROLLED_BACK)
            assert self.files[TEMP + "a7c2_m3.shim"] == self.shim
            self.files[REAL], self.files[BOOT] = self.files[BOOT], self.shim
            self.files[STATE] = req["state_payload"]
        elif req["op"] == mc.M3_OP_UNINSTALL_GUARD:
            self.files[BOOT] = self.files.pop(REAL)
            self.files.pop(STATE)
        else:
            assert req["op"] == mc.M3_OP_STATUS_VERIFY
        if req["op"] != mc.M3_OP_INSTALL_GUARD:
            assert req["state_payload"] == bytes(68)
        if REAL in self.files:
            flags |= mc.M3_RES_FLAG_BOOTIN_REAL_PRESENT | mc.M3_RES_FLAG_GUARD_STATE_PRESENT
        self.files[TEMP + "a7c2_m3.res"] = mc.pack_m3_result(
            version=2, op=req["op"], flags=flags, nonce=req["nonce"],
            bootin_size=len(self.files[BOOT]), bootin_sha256=digest(self.files[BOOT]),
            bootin_real_size=len(self.files.get(REAL, b"")),
            bootin_real_sha256=digest(self.files[REAL]) if REAL in self.files else None,
        )

    def a6(self):
        req = ac.unpack_a6_request_v2(self.files[TEMP + "a7c2_a6.req"])
        self.check_images(req)
        rollback = req["op"] == ac.A6_OP_STAGE_ROLLBACK
        precheck = req["op"] == ac.A6_OP_PRECHECK
        assert bool(req["flags"] & ac.A6_REQ_FLAG_WBI_DROP) == (not precheck)
        phase = tx.RECOVERING if rollback else tx.QUEUED
        assert req["armed_state_payload"] == tx.state_bytes(self.generation, phase)
        assert TEMP + "a7c2_a6.afd" not in self.files
        ard = self.files[TEMP + "a7c2_a6.ard"]
        assert req["ard_size"] == len(ard) and req["ard_sha256"] == digest(ard)
        if rollback:
            assert TEMP + "a7c2_a6.fard" not in self.files
            assert req["afd_size"] == 0 and req["afd_sha256"] == "0" * 64
        else:
            fwd = self.files[TEMP + "a7c2_a6.fard"]
            assert req["afd_size"] == len(fwd) and req["afd_sha256"] == digest(fwd)
            assert tx.describe(fwd, ard)["generation"] == self.generation
        flags = (ac.A6_RES_FLAG_PRELOAD_ABSENT | ac.A6_RES_FLAG_JBUSY_ABSENT | ac.A6_RES_FLAG_USR_RO_INITIAL
                 | ac.A6_RES_FLAG_USR_RO_FINAL | ac.A6_RES_FLAG_M3_GUARD_VERIFIED | ac.A6_RES_FLAG_ALL_FILES_VERIFIED)
        if not precheck:
            self.files[REV], self.files[STATE] = ard, req["armed_state_payload"]
            flags |= ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED | ac.A6_RES_FLAG_STATE_ARMED | ac.A6_RES_FLAG_WBI_DROPPED
            if rollback:
                self.files.pop(FWD, None)
            else:
                self.files[FWD] = fwd
                flags |= ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED
        raw = ac.pack_a6_result(op=req["op"], flags=flags, nonce=req["nonce"], parent_pid=10, child_pid=11,
                                files_total=73, files_verified=73, files_applied=self.applied,
                                bootin_sha256=digest(self.shim), bootin_real_sha256=hm.STOCK_BOOTIN_SHA256,
                                rollback_ard_sha256=None if precheck else digest(ard), wbi_mode_after="0")
        # The shared result fixture packer emits v1. The worker sets the version before computing the CRC.
        body = raw[:8] + struct.pack("<I", ac.A6_ABI_VERSION_V2) + raw[12:-4]
        self.files[TEMP + "a7c2_a6.res"] = body + struct.pack("<I", zlib.crc32(body))


def test_gate2_v2_lifecycle(stock, tmp_path):
    channel = MemoryChannel(stock)
    for index, op in enumerate(("status", "install", "status", "uninstall", "status")):
        session = g2.Gate2M3Session(_test_channel=channel)
        out = tmp_path / str(index)
        result = g2.run_gate2_op(session, op, out, universal_dir=stock)
        assert result["ok"] and result["result"]["version"] == 2
        expected = hm.M3_WORKER_SO_PATH.stat().st_size + mc.M3_REQ_V2_SIZE
        if op == "install":
            expected += len(channel.shim)
            assert 40960 < expected <= 65536
        assert result["staged_bytes_total"] == session.staged_bytes_total == expected
        assert result["max_stage_budget_bytes"] == 65536
        after = result["readback"]["after"]
        if index in (1, 2):
            assert after["bootin"]["sha256"] == digest(channel.shim)
            assert after["bootin_real"]["sha256"] == hm.STOCK_BOOTIN_SHA256
            assert after["guard_state"]["decoded"]["phase"] == "rolled_back"
            assert (out / "state.bin").read_bytes() == tx.state_bytes(channel.generation, tx.ROLLED_BACK)
        else:
            assert after["bootin"]["sha256"] == hm.STOCK_BOOTIN_SHA256
            assert not after["bootin_real"]["present"] and not after["guard_state"]["present"]
        assert not any(path.startswith(TEMP) for path in channel.files)
    with pytest.raises(ValueError, match="v2 aspect_tx_shim does not use v1 64B drill"):
        g2.run_gate2_op(session, "arm-drill", tmp_path / "refused", universal_dir=stock)


def test_gate3_v2_lifecycle(stock, tmp_path, offline_pin):
    channel = MemoryChannel(stock)
    g2.run_gate2_op(g2.Gate2M3Session(_test_channel=channel), "install", tmp_path / "install", universal_dir=stock)
    before = channel.files.copy()
    for op, phase in (("precheck", "rolled_back"), ("stage-apply", "queued"),
                      ("status", "queued"), ("stage-rollback", "recovering")):
        channel.writes.clear()
        session = g3.Gate3Aspect6Session(_test_channel=channel)
        if op == "stage-rollback":
            with pytest.raises(RuntimeError, match="preflight"):
                g3.run_gate3_op(session, op, tmp_path / "busy", universal_dir=stock)
            assert channel.writes == []
            # Model a completed boot. The C worker disallows rollback directly from QUEUED.
            channel.files[STATE] = tx.state_bytes(channel.generation, tx.COMMITTED)
        out = tmp_path / op
        result = g3.run_gate3_op(session, op, out, universal_dir=stock, baseline_dir=STOCK)
        assert result["ok"] and result["guard_abi"] == "v2"
        state = tx.decode_state((out / "state.bin").read_bytes(), channel.generation)
        assert state["phase"] == result["readback"]["after"]["guard_state"]["decoded"]["phase"] == phase
        assert state["boot_pending"] == int(phase == "recovering") and state["attempts"] == 0
        assert result["staged_bytes_total"] == sum(result["staged_files"].values()) <= 131072
        if op == "status":
            assert not channel.writes and result["result"] is None
            continue
        names = ["a7c2_a6.ard", "a7c2_a6.req", "libJit.so"]
        if op != "stage-rollback":
            names.insert(0, "a7c2_a6.fard")
        assert channel.writes == names and result["staged_files"]["a7c2_a6.req"] == 244
        assert result["result"]["files_applied"] == 0 and result["result"]["files_verified"] == 73
        if op == "precheck":
            assert channel.files == before
        else:
            assert REV in channel.files and (FWD in channel.files) == (op == "stage-apply")


def test_rejects_wrong_state_and_userspace_writes(stock, tmp_path, offline_pin):
    channel = MemoryChannel(stock)
    g2.run_gate2_op(g2.Gate2M3Session(_test_channel=channel), "install", tmp_path / "install", universal_dir=stock)
    channel.writes.clear()
    session = g3.Gate3Aspect6Session(_test_channel=channel)
    valid = channel.files[STATE]
    for index, raw in enumerate((tx.state_bytes("f" * 64, tx.ROLLED_BACK), g3.at.GuardState().to_bytes(),
                                 valid[:-1] + bytes([valid[-1] ^ 1]))):
        channel.files[STATE] = raw
        with pytest.raises(RuntimeError, match="preflight"):
            g3.run_gate3_op(session, "precheck", tmp_path / str(index), universal_dir=stock)
        assert not channel.writes
    channel.files[STATE] = valid
    channel.applied = 2
    with pytest.raises(RuntimeError, match="no_userspace_target_writes"):
        g3.run_gate3_op(session, "apply", tmp_path / "write", universal_dir=stock)
    assert (tmp_path / "write/raw_a6_result.bin").stat().st_size == ac.A6_RES_SIZE


def test_windows_portable_ard_roundtrip_and_unpack(monkeypatch, tmp_path):
    from scripts import unpack_bodydata

    at = g3.at
    monkeypatch.setattr(at, "_POSIX_DIR_FD_SUPPORTED", False)

    orig = tmp_path / "orig.bin"
    patched = tmp_path / "patched.bin"
    orig.write_bytes(b"A" * 64 + b"ORIG" + b"B" * 64)
    patched.write_bytes(b"A" * 64 + b"MOD!" + b"B" * 64)

    ard_path = tmp_path / "out" / "delta.ard1"
    at.pack_ard([at.ArdInputSpec("/usr/lib/sample.bin", orig, patched)], ard_path)
    raw = at.read_bundle_file(ard_path, at.ARD_MAX_BYTES)
    assert raw.startswith(b"A7ARD001")

    scratch = tmp_path / "scratch"
    target = scratch / "usr/lib/sample.bin"
    target.parent.mkdir(parents=True)
    target.write_bytes(patched.read_bytes())
    res = at.apply_ard_host(ard_path, scratch)
    assert res == [{"target_path": "/usr/lib/sample.bin", "status": "restored"}]
    assert target.read_bytes() == orig.read_bytes()

    # Verify unpack_bodydata.open_regular works without POSIX O_NOFOLLOW/O_NONBLOCK
    monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)
    monkeypatch.delattr(os, "O_NONBLOCK", raising=False)
    with unpack_bodydata.open_regular(orig) as fh:
        assert fh.read() == orig.read_bytes()
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(orig)
    except OSError:
        pass
    else:
        with pytest.raises(ValueError, match="regular file"):
            unpack_bodydata.open_regular(link)
