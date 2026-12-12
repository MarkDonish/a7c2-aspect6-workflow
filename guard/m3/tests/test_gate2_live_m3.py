"""Pure-offline unit & mocked end-to-end tests for guard/m3/tools/gate2_live_m3.py.

Completely independent of any concurrent rebuild of guard/m3/build/m3_guard_worker.so
by using temporary tmp_path worker/manifest fixtures and zero live USB access.
"""
from __future__ import annotations

import errno
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import types
from typing import Any

import pytest

M3_DIR = Path(__file__).resolve().parent.parent
GUARD_DIR = M3_DIR.parent
PHASE1_ROOT = GUARD_DIR.parent

for _p in (
    M3_DIR / "tools",
    GUARD_DIR / "tools",
    GUARD_DIR / "gate1/tools",
    PHASE1_ROOT / "aspect6/applier/tools",
):
    _ps = str(_p)
    if _ps not in sys.path:
        sys.path.insert(0, _ps)

import ard_tool as at  # noqa: E402
import aspect6_host_manager as a6hm  # noqa: E402
import gate1_macos_transport as gmt  # noqa: E402
import gate2_live_m3 as g2  # noqa: E402
import m3_codec as mc  # noqa: E402
import m3_host_manager as hm  # noqa: E402


def _make_worker_and_manifest(
    base_dir: Path,
    *,
    size: int = 16000,
    dt_needed: list[str] | None = None,
    undef_syms: list[str] | None = None,
    rela_count: int = 0,
    manifest_sha_override: str | None = None,
    manifest_bytes_override: int | None = None,
) -> tuple[Path, Path]:
    so_path = base_dir / "fake_m3_guard_worker.so"
    payload = (b"\x7fELF_FAKE_G2_WORKER" + b"\x00" * size)[:size]
    so_path.write_bytes(payload)
    sha = hashlib.sha256(payload).hexdigest()

    manifest_path = base_dir / "m3_build_manifest.json"
    manifest_doc = {
        "zig_version": "0.17.1-test",
        "m3_guard_worker_so": {
            "path": str(so_path),
            "bytes": len(payload) if manifest_bytes_override is None else manifest_bytes_override,
            "sha256": sha if manifest_sha_override is None else manifest_sha_override,
            "e_machine": "EM_AARCH64",
            "e_type": "ET_DYN",
            "dt_needed": [] if dt_needed is None else dt_needed,
            "undef_syms": [] if undef_syms is None else undef_syms,
            "rela_count": rela_count,
        },
    }
    manifest_path.write_text(json.dumps(manifest_doc, indent=2), encoding="utf-8")
    return so_path, manifest_path


def _make_aspect6_spec(base_dir: Path, *, live_device_enabled: bool = False) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    spec_path = base_dir / "aspect6_spec.json"
    spec_path.write_text(
        json.dumps({"schema": "a7c2_aspect6_spec_v1", "live_device_enabled": live_device_enabled}),
        encoding="utf-8",
    )
    return spec_path


def _build_bk4_record(serial_bytes: bytes, *, version: str = "2.01", region: str = "AP2") -> bytes:
    num_subsys = 0xE8
    subsys_counts = [0] * num_subsys
    subsys_counts[0xE7] = 4
    num_props = 4
    data_offset = 0x100 + num_subsys * 6 + num_props * 6

    prop_entries = []
    data_buf = bytearray()
    for idx in range(4):
        if idx == 3:
            off = data_offset + len(data_buf)
            ptr = (len(serial_bytes) << 24) | off
            prop_entries.append(struct.pack("<HI", 0x01, ptr))
            data_buf.extend(serial_bytes)
        else:
            prop_entries.append(struct.pack("<HI", 0x00, 0xFFFFFFFF))

    total_size = data_offset + len(data_buf)
    hdr = bytearray(0x100)
    struct.pack_into(
        "<III4sIIIII",
        hdr,
        0,
        0x4B434253,
        1,
        1,
        b"BK4\x00",
        num_subsys,
        num_props,
        data_offset,
        len(data_buf),
        0,
    )
    hdr[0x40 : 0x40 + len(version)] = version.encode("latin1")
    hdr[0xC0 : 0xC0 + len(region)] = region.encode("latin1")

    sub_tbl = bytearray()
    cursor = 0
    for cnt in subsys_counts:
        sub_tbl.extend(struct.pack("<HI", cnt, cursor))
        cursor += cnt

    buf = bytearray(hdr) + sub_tbl + b"".join(prop_entries) + data_buf
    assert len(buf) == total_size
    checksum = sum(bytearray(buf[:0x20] + buf[0x24:]))
    struct.pack_into("<I", buf, 0x20, checksum)
    return bytes(buf)


def _build_two_bk4_snapshot(serial_bytes: bytes = b"\xde\xad\xbe\xef") -> bytes:
    r0 = _build_bk4_record(serial_bytes)
    r1 = _build_bk4_record(serial_bytes)
    return b"PAD0" + r0 + b"\x00\x00\x00\x00" + r1


class FakeGate2CameraChannel:
    """In-memory Senser Jiritsu channel simulating M3 worker + bootin_shim cold-boot restore."""

    def __init__(
        self,
        *,
        auto_unlink_jit: bool = True,
        force_status_rc: int = 0,
        force_step_failed: int = 0,
        force_wbi_dropped: bool | None = None,
    ) -> None:
        self.stock_bootin_marker = (hm.GATE1_FULL_PRIMARY / "original/bootin.elf").read_bytes()
        self.files: dict[str, bytes] = {
            "/usr/bin/bootin.elf": self.stock_bootin_marker,
        }
        self.selected: str | None = None
        self.commands: list[tuple[int, bytes]] = []
        self.force_status: int | None = None
        self.auto_unlink_jit = auto_unlink_jit
        self.force_status_rc = force_status_rc
        self.force_step_failed = force_step_failed
        self.force_wbi_dropped = force_wbi_dropped

    def _hash_bootin(self, raw: bytes) -> str:
        return hashlib.sha256(raw).hexdigest()

    def sendSenserPacket(self, pFunc: int, data: bytes) -> tuple[int, bytes]:
        assert pFunc == 0x40
        cat, cmd = struct.unpack_from("<HH", data, 0)
        assert cat == 0x1001
        body = data[4:]
        self.commands.append((cmd, body))

        if self.force_status is not None:
            return 0, struct.pack("<I", self.force_status)

        if cmd == 15:
            self.selected = body[1:-1].decode("ascii")
            return 0, struct.pack("<I", 0)

        assert self.selected is not None
        norm = self.selected.removeprefix("/tmp/jiritsu/../..")

        if cmd == 17:
            if norm not in self.files:
                return 0, struct.pack("<I", gmt.JIRITSU_ERR_NOT_FOUND)
            return 0, struct.pack("<I", 0) + self.files[norm]

        if cmd == 16:
            assert body.startswith(b"\x00\xff\x00")
            self.files[norm] = body[3:]
            if norm == "/tmp/jiritsu/libJit.so":
                self._simulate_worker_dlopen()
            return 0, struct.pack("<I", 0)

        if cmd == 18:
            assert body == b"\x00\xff"
            if norm not in self.files:
                return 0, struct.pack("<I", gmt.JIRITSU_ERR_NOT_FOUND)
            del self.files[norm]
            return 0, struct.pack("<I", 0)

        raise AssertionError(f"Unexpected Jiritsu cmd: {cmd}")

    def _simulate_worker_dlopen(self) -> None:
        if self.auto_unlink_jit:
            self.files.pop("/tmp/jiritsu/libJit.so", None)

        req = mc.unpack_m3_request(self.files["/tmp/jiritsu/a7c2_m3.req"])
        op = req["op"]

        if self.force_status_rc == 0 and self.force_step_failed == 0:
            if op == mc.M3_OP_INSTALL_GUARD:
                shim_data = self.files.pop("/tmp/jiritsu/a7c2_m3.shim")
                assert hashlib.sha256(shim_data).hexdigest() == hm.EXPECTED_BOOTIN_SHIM_SHA256
                if "/usr/bin/bootin.real.elf" not in self.files:
                    self.files["/usr/bin/bootin.real.elf"] = self.files["/usr/bin/bootin.elf"]
                self.files["/usr/bin/bootin.elf"] = shim_data
                self.files["/setting/a7c2_guard/state"] = req["state_payload"]
            elif op == mc.M3_OP_ARM_HARMLESS_DRILL:
                assert "/usr/bin/bootin.real.elf" in self.files
                ard_data = self.files.pop("/tmp/jiritsu/a7c2_m3.ard")
                drill_data = self.files.pop("/tmp/jiritsu/a7c2_m3.drill")
                assert hashlib.sha256(ard_data).hexdigest() == req["ard_sha256"]
                assert hashlib.sha256(drill_data).hexdigest() == req["drill_mut_sha256"]
                self.files["/setting/a7c2_guard/rollback/rollback.ard1"] = ard_data
                self.files["/setting/a7c2_guard/drill_target.bin"] = drill_data
                self.files["/setting/a7c2_guard/state"] = req["state_payload"]
            elif op == mc.M3_OP_UNINSTALL_GUARD:
                real_data = self.files.pop("/usr/bin/bootin.real.elf")
                assert self._hash_bootin(real_data) == hm.STOCK_BOOTIN_SHA256
                self.files["/usr/bin/bootin.elf"] = real_data
                if "/setting/a7c2_guard/sen_armed" in self.files:
                    self.files.pop("/setting/sen/smode", None)
                for path in list(self.files):
                    if path.startswith("/setting/a7c2_guard/"):
                        del self.files[path]

        flags = (
            mc.M3_RES_FLAG_PRELOAD_ABSENT
            | mc.M3_RES_FLAG_JBUSY_ABSENT
            | mc.M3_RES_FLAG_USR_RO_VERIFIED
        )
        if self.force_wbi_dropped is True or (
            self.force_wbi_dropped is None
            and op != mc.M3_OP_STATUS_VERIFY
            and (req["flags"] & mc.M3_REQ_FLAG_WBI_DROP)
        ):
            flags |= mc.M3_RES_FLAG_WBI_DROPPED

        bootin_raw = self.files["/usr/bin/bootin.elf"]
        bootin_sz = len(bootin_raw)
        bootin_sha = self._hash_bootin(bootin_raw)

        bootin_real_raw = self.files.get("/usr/bin/bootin.real.elf")
        if bootin_real_raw is not None:
            flags |= mc.M3_RES_FLAG_BOOTIN_REAL_PRESENT
            bootin_real_sz = len(bootin_real_raw)
            bootin_real_sha = self._hash_bootin(bootin_real_raw)
        else:
            bootin_real_sz = 0
            bootin_real_sha = b"\x00" * 32

        if "/setting/a7c2_guard/state" in self.files:
            flags |= mc.M3_RES_FLAG_GUARD_STATE_PRESENT

        drill_raw = self.files.get("/setting/a7c2_guard/drill_target.bin")
        if drill_raw is not None:
            flags |= mc.M3_RES_FLAG_DRILL_TARGET_PRESENT
            drill_sha = hashlib.sha256(drill_raw).digest()
        else:
            drill_sha = b"\x00" * 32

        self.files["/tmp/jiritsu/a7c2_m3.res"] = mc.pack_m3_result(
            op=op,
            status_rc=self.force_status_rc,
            step_failed=self.force_step_failed,
            unlink_rc=0 if self.auto_unlink_jit else -1,
            parent_pid=519,
            child_pid=912,
            euid=0,
            flags=flags,
            nonce=req["nonce"],
            usr_free_bytes=59213824,
            setting_free_bytes=6144000,
            bootin_size=bootin_sz,
            bootin_real_size=bootin_real_sz,
            bootin_sha256=bootin_sha,
            bootin_real_sha256=bootin_real_sha,
            drill_target_sha256=drill_sha,
            wbi_mode_before=b"2",
            wbi_mode_after=b"0" if (flags & mc.M3_RES_FLAG_WBI_DROPPED) else b"2",
        )

    def simulate_cold_boot_shim_restore(self, scratch_root: Path) -> None:
        """Simulate bootin_shim.elf running on cold boot: apply ARD1 (64 B -> 41 B) & update GuardState."""
        st = at.GuardState.from_bytes(self.files["/setting/a7c2_guard/state"])
        assert st.mode == at.MODE_FLASH_DELTA and st.boot_pending == 1

        ard_file = scratch_root / "rollback.ard1"
        sim_fs = scratch_root / "cam_root"
        target_rel = hm.DRILL_TARGET_CAMERA_PATH.lstrip("/")
        sim_target = sim_fs / target_rel
        sim_target.parent.mkdir(parents=True, exist_ok=True)
        ard_file.write_bytes(self.files["/setting/a7c2_guard/rollback/rollback.ard1"])
        sim_target.write_bytes(self.files["/setting/a7c2_guard/drill_target.bin"])

        res = at.apply_ard_host(ard_file, sim_fs)
        assert res[0]["status"] == "restored"
        self.files["/setting/a7c2_guard/drill_target.bin"] = sim_target.read_bytes()

        next_st = at.GuardState(
            version=st.version,
            mode=at.MODE_ROLLED_BACK,
            boot_pending=0,
            rollback_attempts=0,
            max_rollback_retry=st.max_rollback_retry,
            flags=st.flags,
            health_delay_sec=st.health_delay_sec,
            last_event=at.EVENT_ROLLED_BACK,
            last_errno=0,
            boot_count=st.boot_count + 1,
        )
        self.files["/setting/a7c2_guard/state"] = next_st.to_bytes()


class _FakeCamera:
    def getBackupPresetData(self, preset: bool = True) -> bytes:
        return _build_two_bk4_snapshot()


# ---------------------------------------------------------------------------
# 1. Zero USB/PMCA imports, dry-run, and surface restrictions
# ---------------------------------------------------------------------------


def test_zero_usb_pmca_imports_on_module_load_and_dry_run(tmp_path: Path, capsys):
    # Fresh Python subprocess check for module load
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.path.insert(0, 'guard/m3/tools'); "
                "import gate2_live_m3 as g2; "
                "assert not any(m.startswith('usb') or m.startswith('pmca') for m in sys.modules)"
            ),
        ],
        cwd=str(PHASE1_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    so_path, manifest_path = _make_worker_and_manifest(tmp_path)
    worker_sha = hashlib.sha256(so_path.read_bytes()).hexdigest()

    dry_proc = subprocess.run(
        [
            sys.executable,
            "guard/m3/tools/gate2_live_m3.py",
            "--dry-run",
            "--worker-so",
            str(so_path),
            "--manifest",
            str(manifest_path),
            "--bootin-shim",
            str(hm.BOOTIN_SHIM_PATH),
        ],
        cwd=str(PHASE1_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry_proc.returncode == 0, dry_proc.stderr
    assert "USB/PMCA Modules Loaded     = False" in dry_proc.stdout

    before_usb = {m for m in sys.modules if m.startswith("usb") or m.startswith("pmca")}
    rc = g2.main(
        [
            "--dry-run",
            "--worker-so",
            str(so_path),
            "--manifest",
            str(manifest_path),
            "--bootin-shim",
            str(hm.BOOTIN_SHIM_PATH),
        ]
    )
    assert rc == 0
    after_usb = {m for m in sys.modules if m.startswith("usb") or m.startswith("pmca")}
    assert after_usb == before_usb

    out = capsys.readouterr().out
    assert "gate2_m3_only" in out
    assert "ASPECT6_LIVE_DEVICE_ENABLED = False" in out
    assert "CAMERA_WRITE_ENABLED        = False" in out
    assert f"USB/PMCA Modules Loaded     = {bool(before_usb)}" in out
    assert worker_sha in out
    assert hm.EXPECTED_BOOTIN_SHIM_SHA256 in out
    assert "40960 B" in out
    assert "arm-drill" in out

    # Default mode with no flags runs dry-run as well
    rc_default = g2.main(
        [
            "--worker-so",
            str(so_path),
            "--manifest",
            str(manifest_path),
        ]
    )
    assert rc_default == 0
    capsys.readouterr()

    # Forbidden Aspect6 / general write methods must never exist on Gate2M3Session
    for forbidden in (
        "cp_write",
        "ap_write",
        "writeBackup",
        "saveBackup",
        "setBackupPresetData",
        "writeMemory",
        "stage_gate1_temp",
        "delete_gate1_temp",
        "apply_aspect6",
    ):
        assert not hasattr(g2, forbidden)
        assert not hasattr(g2.Gate2M3Session, forbidden)


# ---------------------------------------------------------------------------
# 2. validate_gate2_guardrails failure modes (100% offline & race-free)
# ---------------------------------------------------------------------------


def test_validate_gate2_guardrails_failure_modes(tmp_path: Path, monkeypatch):
    def _must_not_open_usb(*args, **kwargs):
        raise AssertionError("Gate2M3Session must never be instantiated when guardrails fail")

    monkeypatch.setattr(g2, "Gate2M3Session", _must_not_open_usb)

    so_path, manifest_path = _make_worker_and_manifest(tmp_path)
    spec_ok = _make_aspect6_spec(tmp_path, live_device_enabled=False)
    empty_out = tmp_path / "empty_out"
    empty_out.mkdir()
    non_empty_out = tmp_path / "non_empty_out"
    non_empty_out.mkdir()
    (non_empty_out / "existing.txt").write_text("keep", encoding="utf-8")

    # 1. Missing --confirm-gate2-m3-only
    with pytest.raises(ValueError, match="confirm-gate2-m3-only"):
        g2.main(
            [
                "--live",
                "--op",
                "status",
                "--confirm-battery-over-50",
                "--confirm-firmware",
                "2.01",
                "--output-dir",
                str(empty_out),
                "--worker-so",
                str(so_path),
                "--manifest",
                str(manifest_path),
            ]
        )

    # 2. Missing --confirm-battery-over-50
    with pytest.raises(ValueError, match="confirm-battery-over-50"):
        g2.main(
            [
                "--live",
                "--op",
                "status",
                "--confirm-gate2-m3-only",
                "--confirm-firmware",
                "2.01",
                "--output-dir",
                str(empty_out),
                "--worker-so",
                str(so_path),
                "--manifest",
                str(manifest_path),
            ]
        )

    # 3. Wrong firmware
    with pytest.raises(ValueError, match="2.01"):
        g2.main(
            [
                "--live",
                "--op",
                "status",
                "--confirm-gate2-m3-only",
                "--confirm-battery-over-50",
                "--confirm-firmware",
                "2.00",
                "--output-dir",
                str(empty_out),
                "--worker-so",
                str(so_path),
                "--manifest",
                str(manifest_path),
            ]
        )

    # 4. Missing or invalid --op
    with pytest.raises(ValueError, match="--op"):
        g2.main(
            [
                "--live",
                "--confirm-gate2-m3-only",
                "--confirm-battery-over-50",
                "--confirm-firmware",
                "2.01",
                "--output-dir",
                str(empty_out),
                "--worker-so",
                str(so_path),
                "--manifest",
                str(manifest_path),
            ]
        )
    with pytest.raises(ValueError, match="--op"):
        g2.validate_gate2_guardrails(
            op="aspect6-apply",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=empty_out,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            aspect6_spec_path=spec_ok,
        )

    # 5. Missing / non-empty / file --output-dir & bad --poll-timeout
    with pytest.raises(ValueError, match="--output-dir"):
        g2.validate_gate2_guardrails(
            op="status",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=None,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            aspect6_spec_path=spec_ok,
        )
    with pytest.raises(ValueError, match="为空"):
        g2.main(
            [
                "--live",
                "--op",
                "status",
                "--confirm-gate2-m3-only",
                "--confirm-battery-over-50",
                "--confirm-firmware",
                "2.01",
                "--output-dir",
                str(non_empty_out),
                "--worker-so",
                str(so_path),
                "--manifest",
                str(manifest_path),
            ]
        )
    not_a_dir = tmp_path / "file.txt"
    not_a_dir.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="不是目录"):
        g2.validate_gate2_guardrails(
            op="status",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=not_a_dir,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            aspect6_spec_path=spec_ok,
        )
    with pytest.raises(ValueError, match="poll-timeout"):
        g2.validate_gate2_guardrails(
            op="status",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=empty_out,
            poll_timeout=0,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            aspect6_spec_path=spec_ok,
        )

    # 6. Aspect6 & safety lock checks
    spec_bad = _make_aspect6_spec(tmp_path / "bad_spec", live_device_enabled=True)
    with pytest.raises(RuntimeError, match="aspect6_spec.json"):
        g2.validate_gate2_guardrails(
            op="status",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=empty_out,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            aspect6_spec_path=spec_bad,
        )

    with monkeypatch.context() as mp:
        mp.setattr(a6hm, "ASPECT6_LIVE_DEVICE_ENABLED", True)
        with pytest.raises(RuntimeError, match="ASPECT6_LIVE_DEVICE_ENABLED"):
            g2.validate_gate2_guardrails(
                op="status",
                confirm_gate2_m3_only=True,
                confirm_battery_over_50=True,
                confirm_firmware="2.01",
                output_dir=empty_out,
                worker_so_path=so_path,
                manifest_path=manifest_path,
                aspect6_spec_path=spec_ok,
            )

    with monkeypatch.context() as mp:
        mp.setattr(gmt, "CAMERA_WRITE_ENABLED", True)
        with pytest.raises(RuntimeError, match="CAMERA_WRITE_ENABLED"):
            g2.validate_gate2_guardrails(
                op="status",
                confirm_gate2_m3_only=True,
                confirm_battery_over_50=True,
                confirm_firmware="2.01",
                output_dir=empty_out,
                worker_so_path=so_path,
                manifest_path=manifest_path,
                aspect6_spec_path=spec_ok,
            )

    with monkeypatch.context() as mp:
        mp.setattr(hm, "M3_LIVE_DEVICE_ENABLED", True)
        with pytest.raises(RuntimeError, match="M3_LIVE_DEVICE_ENABLED"):
            g2.validate_gate2_guardrails(
                op="status",
                confirm_gate2_m3_only=True,
                confirm_battery_over_50=True,
                confirm_firmware="2.01",
                output_dir=empty_out,
                worker_so_path=so_path,
                manifest_path=manifest_path,
                aspect6_spec_path=spec_ok,
            )

    # 7. Tampered bootin_shim.elf & missing shim
    bad_shim = tmp_path / "bad_shim.elf"
    bad_shim.write_bytes(b"\x7fELF" + b"\x01" * (hm.EXPECTED_BOOTIN_SHIM_SIZE - 4))
    with pytest.raises(ValueError, match="bootin_shim.elf"):
        g2.validate_gate2_guardrails(
            op="install",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=empty_out,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            bootin_shim_path=bad_shim,
            aspect6_spec_path=spec_ok,
        )
    with pytest.raises(FileNotFoundError, match="bootin_shim.elf"):
        g2.validate_gate2_guardrails(
            op="status",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=empty_out,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            bootin_shim_path=tmp_path / "missing_shim.elf",
            aspect6_spec_path=spec_ok,
        )

    # 8. Tampered worker.so vs manifest, oversized > 32768, DT_NEEDED, undef_syms, rela_count != 0
    bad_hash_dir = tmp_path / "bad_hash"
    bad_hash_dir.mkdir()
    bad_so, bad_man = _make_worker_and_manifest(
        bad_hash_dir, manifest_sha_override="f" * 64
    )
    with pytest.raises(ValueError, match="不一致"):
        g2.validate_gate2_guardrails(
            op="status",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=empty_out,
            worker_so_path=bad_so,
            manifest_path=bad_man,
            aspect6_spec_path=spec_ok,
        )

    oversize_dir = tmp_path / "oversize"
    oversize_dir.mkdir()
    ov_so, ov_man = _make_worker_and_manifest(oversize_dir, size=32769)
    with pytest.raises(ValueError, match="32768"):
        g2.validate_gate2_guardrails(
            op="status",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=empty_out,
            worker_so_path=ov_so,
            manifest_path=ov_man,
            aspect6_spec_path=spec_ok,
        )

    # Worker <= 32768 B but combined with bootin_shim + req exceeds 40,960 B cap on install
    budget_dir = tmp_path / "budget_ov"
    budget_dir.mkdir()
    bg_so, bg_man = _make_worker_and_manifest(budget_dir, size=30000)
    with pytest.raises(ValueError, match="暂存预算超限"):
        g2.validate_gate2_guardrails(
            op="install",
            confirm_gate2_m3_only=True,
            confirm_battery_over_50=True,
            confirm_firmware="2.01",
            output_dir=empty_out,
            worker_so_path=bg_so,
            manifest_path=bg_man,
            aspect6_spec_path=spec_ok,
        )

    for label, kwargs, match_str in (
        ("dt", {"dt_needed": ["libc.so.6"]}, "DT_NEEDED"),
        ("undef", {"undef_syms": ["dlopen"]}, "undef_syms"),
        ("rela", {"rela_count": 3}, "rela_count"),
    ):
        d = tmp_path / f"bad_{label}"
        d.mkdir()
        s, m = _make_worker_and_manifest(d, **kwargs)
        with pytest.raises(ValueError, match=match_str):
            g2.validate_gate2_guardrails(
                op="status",
                confirm_gate2_m3_only=True,
                confirm_battery_over_50=True,
                confirm_firmware="2.01",
                output_dir=empty_out,
                worker_so_path=s,
                manifest_path=m,
                aspect6_spec_path=spec_ok,
            )


# ---------------------------------------------------------------------------
# 3. Gate2M3Session Jiritsu transport, budget, identity pin, & lazy exit
# ---------------------------------------------------------------------------


def test_gate2_m3_session_transport_gates_budget_and_identity_pin(monkeypatch):
    # Pinned identity enforcement
    assert g2.PINNED_EXPECTED_IDENTITY == {
        "model": "ILCE-7CM2",
        "serial_sha256": hm.PINNED_SERIAL_SHA256,
    }
    with pytest.raises(ValueError, match="expected_identity pinned"):
        g2.Gate2M3Session(
            expected_identity={"model": "ILCE-7CM2", "serial_sha256": "0" * 64},
            _test_channel=FakeGate2CameraChannel(),
        )

    ch = FakeGate2CameraChannel()
    cam = _FakeCamera()
    before_usb = {m for m in sys.modules if m.startswith("usb") or m.startswith("pmca")}
    with g2.Gate2M3Session(_test_channel=ch, _test_camera=cam) as sess:
        assert sess.expected_identity == g2.PINNED_EXPECTED_IDENTITY
        assert sess.read_path("/setting/a7c2_guard/state", missing=True) is None
        assert sess.read_path("/usr/bin/bootin.elf") == ch.stock_bootin_marker

        # Traversal rejected
        for bad_path in ("relative/path", "/a/../b", "/cp/bad\x00", "/cp/"):
            with pytest.raises(ValueError):
                sess.read_path(bad_path, missing=True)

        # Allowlist enforced
        with pytest.raises(ValueError):
            sess.stage_m3_temp("evil.so", b"bad")
        with pytest.raises(ValueError):
            sess.delete_m3_temp("evil.so")

        # Prechecks: preload, jbusy, target already exists
        ch.files["/etc/ld.so.preload"] = b"bad"
        with pytest.raises(RuntimeError, match="ld.so.preload"):
            sess.stage_m3_temp("a7c2_m3.req", b"x" * 16)
        del ch.files["/etc/ld.so.preload"]

        ch.files["/tmp/jbusy"] = b"1"
        with pytest.raises(RuntimeError, match="jbusy"):
            sess.stage_m3_temp("a7c2_m3.req", b"x" * 16)
        del ch.files["/tmp/jbusy"]

        ch.files["/tmp/jiritsu/a7c2_m3.req"] = b"stale"
        with pytest.raises(RuntimeError, match="已存在"):
            sess.stage_m3_temp("a7c2_m3.req", b"y" * 16)
        sess.delete_m3_temp("a7c2_m3.req")
        assert "/tmp/jiritsu/a7c2_m3.req" not in ch.files

        # Budget <= 40,960 B
        sess.stage_m3_temp("a7c2_m3.tmp", b"A" * 30000)
        assert sess.staged_bytes_total == 30000
        with pytest.raises(RuntimeError, match="预算超限"):
            sess.stage_m3_temp("libJit.so", b"B" * 11000)
        sess.delete_m3_temp("a7c2_m3.tmp")

        # Non-0x10000006 Jiritsu status raises even with missing=True
        ch.force_status = 0x10000009
        with pytest.raises(RuntimeError, match="0x10000009"):
            sess.read_path("/setting/a7c2_guard/state", missing=True)
        ch.force_status = None

        # Healthy flag flips False on transport exception inside call()
        def _boom(*_args, **_kwargs):
            raise TimeoutError("simulated usb timeout")

        monkeypatch.setattr(ch, "sendSenserPacket", _boom)
        with pytest.raises(TimeoutError, match="simulated usb timeout"):
            sess.read_path("/setting/a7c2_guard/state", missing=True)
        assert sess.healthy is False
        with pytest.raises(RuntimeError, match="会话状态未知"):
            sess.read_path("/usr/bin/bootin.elf")
    after_usb = {m for m in sys.modules if m.startswith("usb") or m.startswith("pmca")}
    assert after_usb == before_usb

    # Verify live __exit__ cleanup path calls auth.stop(), dispose_resources, wait_normal_return
    disposed: list[Any] = []
    stopped: list[bool] = []
    waited: list[bool] = []

    fake_usb = types.ModuleType("usb")
    fake_usb_util = types.ModuleType("usb.util")
    fake_usb_util.dispose_resources = lambda dev: disposed.append(dev)
    fake_usb_core = types.ModuleType("usb.core")
    fake_usb_core.find = lambda **kw: None
    fake_usb.util = fake_usb_util
    fake_usb.core = fake_usb_core

    monkeypatch.setitem(sys.modules, "usb", fake_usb)
    monkeypatch.setitem(sys.modules, "usb.util", fake_usb_util)
    monkeypatch.setitem(sys.modules, "usb.core", fake_usb_core)
    monkeypatch.setattr(gmt, "wait_normal_return", lambda fn: waited.append(True) or True)
    monkeypatch.setattr(gmt, "get_libusb_backend", lambda: object())

    class _FakeAuth:
        def stop(self) -> None:
            stopped.append(True)

    s_live = g2.Gate2M3Session(_test_channel=ch, _test_camera=cam)
    s_live._live_usb = True
    s_live.auth = _FakeAuth()
    s_live.dev = "FAKE_DEV"
    s_live.__exit__(None, None, None)
    assert stopped == [True]
    assert disposed == ["FAKE_DEV"]
    assert waited == [True] or sys.platform != "darwin"


# ---------------------------------------------------------------------------
# 4. Mocked end-to-end 4-op + cold-reboot restoration + --cleanup-only
# ---------------------------------------------------------------------------


def test_end_to_end_gate2_4_op_cold_reboot_flow_and_cleanup_only(
    tmp_path: Path, monkeypatch, capsys
):
    so_path, manifest_path = _make_worker_and_manifest(tmp_path)
    channel = FakeGate2CameraChannel()
    cam = _FakeCamera()

    orig_session_cls = g2.Gate2M3Session

    def _open_session(*args, **kwargs):
        return orig_session_cls(_test_channel=channel, _test_camera=cam)

    monkeypatch.setattr(g2, "Gate2M3Session", _open_session)

    def _run_live_cli(op_name: str, out_dir: Path, extra_flags: list[str] | None = None) -> int:
        argv = [
            "--live",
            "--op",
            op_name,
            "--confirm-gate2-m3-only",
            "--confirm-battery-over-50",
            "--confirm-firmware",
            "2.01",
            "--output-dir",
            str(out_dir),
            "--worker-so",
            str(so_path),
            "--manifest",
            str(manifest_path),
            "--bootin-shim",
            str(hm.BOOTIN_SHIM_PATH),
            "--poll-timeout",
            "5.0",
        ]
        if extra_flags:
            argv.extend(extra_flags)
        return g2.main(argv)

    # 1. Pre-install status
    d1 = tmp_path / "01_status_pre"
    assert _run_live_cli("status", d1) == 0
    r1 = json.loads((d1 / "m3_result.json").read_text(encoding="utf-8"))
    rb1 = json.loads((d1 / "guard_state_readback.json").read_text(encoding="utf-8"))
    assert r1["scope"] == "gate2_m3_only"
    assert r1["result"]["bootin_real_present"] is False
    assert r1["result"]["bootin_sha256"] == hm.STOCK_BOOTIN_SHA256
    assert rb1["after"]["guard_state"]["present"] is False
    assert rb1["after"]["drill_target"]["classification"] == "absent"
    assert not (d1 / "state.bin").exists()
    assert not (d1 / "drill_target.bin").exists()
    assert (d1 / "m3_result.md").is_file()

    # 2. Install Boot-Guard (MODE_DISABLED, boot_pending=0)
    d2 = tmp_path / "02_install"
    assert _run_live_cli("install", d2) == 0
    r2 = json.loads((d2 / "m3_result.json").read_text(encoding="utf-8"))
    rb2 = json.loads((d2 / "guard_state_readback.json").read_text(encoding="utf-8"))
    assert r2["staged_bytes_total"] <= hm.MAX_M3_STAGE_BUDGET_BYTES
    assert r2["result"]["wbi_dropped"] is True
    assert r2["result"]["bootin_sha256"] == hm.EXPECTED_BOOTIN_SHIM_SHA256
    assert r2["result"]["bootin_real_present"] is True
    assert r2["result"]["bootin_real_sha256"] == hm.STOCK_BOOTIN_SHA256
    assert rb2["after"]["guard_state"]["decoded"]["mode"] == at.MODE_DISABLED
    assert rb2["after"]["guard_state"]["decoded"]["boot_pending"] == 0
    st2 = at.GuardState.from_bytes((d2 / "state.bin").read_bytes())
    assert st2.mode == at.MODE_DISABLED and st2.boot_pending == 0
    assert not (d2 / "drill_target.bin").exists()

    # 3. Arm 64 B harmless drill (MODE_FLASH_DELTA, boot_pending=1, drill_target=64 B)
    d3 = tmp_path / "03_arm_drill"
    assert _run_live_cli("arm-drill", d3) == 0
    out3 = capsys.readouterr().out
    assert "拔出电池" in out3
    r3 = json.loads((d3 / "m3_result.json").read_text(encoding="utf-8"))
    rb3 = json.loads((d3 / "guard_state_readback.json").read_text(encoding="utf-8"))
    assert r3["staged_bytes_total"] <= hm.MAX_M3_STAGE_BUDGET_BYTES
    assert r3["result"]["wbi_dropped"] is True
    assert rb3["after"]["guard_state"]["decoded"]["mode"] == at.MODE_FLASH_DELTA
    assert rb3["after"]["guard_state"]["decoded"]["boot_pending"] == 1
    assert rb3["after"]["drill_target"]["classification"] == "mutated_64b"
    assert (d3 / "drill_target.bin").read_bytes() == hm.DRILL_MUT_BYTES
    st3 = at.GuardState.from_bytes((d3 / "state.bin").read_bytes())
    assert st3.mode == at.MODE_FLASH_DELTA and st3.boot_pending == 1

    # 4. Simulate cold-boot bootin_shim.elf ARD1 rollback (64 B -> 41 B, MODE_ROLLED_BACK)
    channel.simulate_cold_boot_shim_restore(tmp_path / "sim_cold_boot")

    # 5. Post-cold-boot status verification
    d4 = tmp_path / "04_status_post_boot"
    assert _run_live_cli("status", d4) == 0
    rb4 = json.loads((d4 / "guard_state_readback.json").read_text(encoding="utf-8"))
    assert rb4["after"]["guard_state"]["decoded"]["mode"] == at.MODE_ROLLED_BACK
    assert rb4["after"]["guard_state"]["decoded"]["boot_pending"] == 0
    assert rb4["after"]["guard_state"]["decoded"]["last_event"] == at.EVENT_ROLLED_BACK
    assert rb4["after"]["guard_state"]["decoded"]["boot_count"] == 1
    assert rb4["after"]["drill_target"]["classification"] == "orig_41b"
    assert rb4["after"]["drill_target"]["bytes"] == 41
    assert (d4 / "drill_target.bin").read_bytes() == hm.DRILL_ORIG_BYTES
    st4 = at.GuardState.from_bytes((d4 / "state.bin").read_bytes())
    assert st4.mode == at.MODE_ROLLED_BACK and st4.boot_pending == 0

    # 6. Uninstall Boot-Guard (test --no-wbi-drop flag handling too)
    d5 = tmp_path / "05_uninstall"
    assert _run_live_cli("uninstall", d5, extra_flags=["--no-wbi-drop"]) == 0
    r5 = json.loads((d5 / "m3_result.json").read_text(encoding="utf-8"))
    rb5 = json.loads((d5 / "guard_state_readback.json").read_text(encoding="utf-8"))
    assert r5["effective_flags"] == 0
    assert r5["result"]["wbi_dropped"] is False
    assert r5["result"]["bootin_real_present"] is False
    assert r5["result"]["guard_state_present"] is False
    assert r5["result"]["drill_target_present"] is False
    assert r5["result"]["bootin_sha256"] == hm.STOCK_BOOTIN_SHA256
    assert rb5["after"]["guard_state"]["present"] is False
    assert rb5["after"]["drill_target"]["classification"] == "absent"
    assert not (d5 / "state.bin").exists()
    assert not (d5 / "drill_target.bin").exists()

    # 7. Final post-uninstall status check
    d6 = tmp_path / "06_status_final"
    assert _run_live_cli("status", d6) == 0
    r6 = json.loads((d6 / "m3_result.json").read_text(encoding="utf-8"))
    assert r6["result"]["bootin_real_present"] is False
    assert r6["result"]["guard_state_present"] is False
    assert r6["result"]["drill_target_present"] is False
    assert r6["result"]["bootin_sha256"] == hm.STOCK_BOOTIN_SHA256
    assert not any(k.startswith("/tmp/jiritsu/") for k in channel.files)

    # 8. --cleanup-only deletes only M3_TEMP_ALLOWLIST leftovers under /tmp/jiritsu/
    channel.files["/tmp/jiritsu/a7c2_m3.req"] = b"stale_req"
    channel.files["/tmp/jiritsu/a7c2_m3.res"] = b"stale_res"
    channel.files["/tmp/jiritsu/libJit.so"] = b"stale_jit"
    assert g2.main(["--cleanup-only"]) == 0
    cleanup_out = capsys.readouterr().out
    assert "deleted_and_verified_absent" in cleanup_out
    assert not any(k.startswith("/tmp/jiritsu/") for k in channel.files)


def test_run_gate2_op_post_op_assertion_failures(tmp_path: Path, monkeypatch):
    so_path, manifest_path = _make_worker_and_manifest(tmp_path)

    # 1. Missing WBI drop on mutating op fails strict post-op assertion AND preserves forensic files
    ch_no_wbi = FakeGate2CameraChannel(force_wbi_dropped=False)
    sess = g2.Gate2M3Session(_test_channel=ch_no_wbi, _test_camera=_FakeCamera())
    fail_wbi_dir = tmp_path / "fail_wbi"
    with pytest.raises(RuntimeError, match="wbi_dropped"):
        g2.run_gate2_op(
            sess,
            "install",
            fail_wbi_dir,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            bootin_shim_path=hm.BOOTIN_SHIM_PATH,
            poll_timeout=2.0,
            poll_interval=0.01,
        )
    assert (fail_wbi_dir / "raw_m3_result.bin").is_file()
    assert (fail_wbi_dir / "guard_state_readback.json").is_file()
    assert (fail_wbi_dir / "m3_result.md").is_file()
    fw_doc = json.loads((fail_wbi_dir / "m3_result.json").read_text(encoding="utf-8"))
    assert fw_doc["ok"] is False and "wbi_dropped" in fw_doc["assertion_error"]

    # 1b. Non-zero worker status_rc preserves raw_m3_result.bin & m3_result.json before raising
    ch_err = FakeGate2CameraChannel(force_status_rc=-errno.EBUSY, force_step_failed=16)
    sess_err = g2.Gate2M3Session(_test_channel=ch_err, _test_camera=_FakeCamera())
    fail_err_dir = tmp_path / "fail_worker_rc"
    with pytest.raises(RuntimeError, match="status_rc=-16, step_failed=16"):
        g2.run_gate2_op(
            sess_err,
            "install",
            fail_err_dir,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            bootin_shim_path=hm.BOOTIN_SHIM_PATH,
            poll_timeout=2.0,
            poll_interval=0.01,
        )
    assert len((fail_err_dir / "raw_m3_result.bin").read_bytes()) == mc.M3_RES_SIZE
    fe_doc = json.loads((fail_err_dir / "m3_result.json").read_text(encoding="utf-8"))
    assert fe_doc["ok"] is False and fe_doc["result"]["status_rc"] == -errno.EBUSY

    # 1c. USB drop (session.healthy becomes False) propagates root TimeoutError unmasked
    ch_drop = FakeGate2CameraChannel()
    sess_drop = g2.Gate2M3Session(_test_channel=ch_drop, _test_camera=_FakeCamera())

    def _boom_packet(_pFunc: int, data: bytes):
        _cat, cmd = struct.unpack_from("<HH", data, 0)
        if cmd == 17 and ch_drop.selected == "/tmp/jiritsu/a7c2_m3.res":
            raise TimeoutError("simulated_dock_disconnect")
        return FakeGate2CameraChannel.sendSenserPacket(ch_drop, _pFunc, data)

    monkeypatch.setattr(ch_drop, "sendSenserPacket", _boom_packet)
    with pytest.raises(TimeoutError, match="simulated_dock_disconnect"):
        g2.run_gate2_op(
            sess_drop,
            "status",
            tmp_path / "fail_dock_drop",
            worker_so_path=so_path,
            manifest_path=manifest_path,
            bootin_shim_path=hm.BOOTIN_SHIM_PATH,
            poll_timeout=2.0,
            poll_interval=0.01,
        )
    assert sess_drop.healthy is False

    # 2. Direct _assert_post_op_invariants checks for safety flags, install, arm-drill, uninstall
    base_res = {
        "self_unlinked": True,
        "euid_zero": True,
        "detached_child": True,
        "preload_absent": True,
        "jbusy_absent": True,
        "usr_ro_verified": True,
        "nonce_verified": True,
        "status_rc": 0,
        "step_failed": 0,
        "wbi_dropped": True,
        "wbi_mode_after": "0",
        "bootin_sha256": hm.EXPECTED_BOOTIN_SHIM_SHA256,
        "bootin_real_present": True,
        "bootin_real_sha256": hm.STOCK_BOOTIN_SHA256,
        "guard_state_present": True,
        "drill_target_present": False,
        "drill_target_sha256": "00" * 32,
    }
    base_op_out = {
        "staged_bytes_total": 20000,
        "result": dict(base_res),
    }
    disabled_state = g2._decode_guard_state(
        at.GuardState(mode=at.MODE_DISABLED, boot_pending=0).to_bytes()
    )
    absent_drill = g2._classify_drill_target(None)

    # Bad usr_ro_verified -> fails all ops
    bad_ro = {"staged_bytes_total": 20000, "result": {**base_res, "usr_ro_verified": False}}
    with pytest.raises(RuntimeError, match="usr_ro_verified"):
        g2._assert_post_op_invariants("install", mc.M3_REQ_FLAG_WBI_DROP, bad_ro, disabled_state, absent_drill)

    # Install with wrong GuardState mode -> fails
    wrong_mode_state = g2._decode_guard_state(
        at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0).to_bytes()
    )
    with pytest.raises(RuntimeError, match="MODE_DISABLED"):
        g2._assert_post_op_invariants(
            "install", mc.M3_REQ_FLAG_WBI_DROP, base_op_out, wrong_mode_state, absent_drill
        )

    # Arm-drill with wrong drill_target (41B instead of 64B) -> fails
    armed_state = g2._decode_guard_state(
        at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1).to_bytes()
    )
    wrong_drill = g2._classify_drill_target(hm.DRILL_ORIG_BYTES)
    arm_op_out = {
        "staged_bytes_total": 20000,
        "result": {
            **base_res,
            "drill_target_present": True,
            "drill_target_sha256": wrong_drill["sha256"],
        },
    }
    with pytest.raises(RuntimeError, match="64 B"):
        g2._assert_post_op_invariants(
            "arm-drill", mc.M3_REQ_FLAG_WBI_DROP, arm_op_out, armed_state, wrong_drill
        )

    # Uninstall with non-stock bootin.elf -> fails
    uninst_op_out = {
        "staged_bytes_total": 20000,
        "result": {
            **base_res,
            "bootin_real_present": False,
            "guard_state_present": False,
            "drill_target_present": False,
            "bootin_sha256": hm.EXPECTED_BOOTIN_SHIM_SHA256,
        },
    }
    with pytest.raises(RuntimeError, match="STOCK_BOOTIN_SHA256|原厂"):
        g2._assert_post_op_invariants(
            "uninstall",
            mc.M3_REQ_FLAG_WBI_DROP,
            uninst_op_out,
            g2._decode_guard_state(None),
            absent_drill,
        )

    # WBI dropped=True but wbi_mode_after != "0" -> fails
    bad_wbi_mode = {
        "staged_bytes_total": 20000,
        "result": {**base_res, "wbi_dropped": True, "wbi_mode_after": "2"},
    }
    with pytest.raises(RuntimeError, match="wbi_mode_after"):
        g2._assert_post_op_invariants("install", mc.M3_REQ_FLAG_WBI_DROP, bad_wbi_mode, disabled_state, absent_drill)

    # Uninstall with leftover rollback.ard1 or rescue_once -> fails
    uninst_ok_res = {
        "staged_bytes_total": 20000,
        "result": {
            **base_res,
            "bootin_real_present": False,
            "guard_state_present": False,
            "drill_target_present": False,
            "bootin_sha256": hm.STOCK_BOOTIN_SHA256,
        },
    }
    with pytest.raises(RuntimeError, match="rollback.ard1"):
        g2._assert_post_op_invariants(
            "uninstall",
            mc.M3_REQ_FLAG_WBI_DROP,
            uninst_ok_res,
            g2._decode_guard_state(None),
            absent_drill,
            post_rollback_info={"present": True, "bytes": 156, "sha256": "aa" * 32},
            post_rescue_info={"present": False, "bytes": 0, "sha256": None},
        )
    with pytest.raises(RuntimeError, match="rescue_once"):
        g2._assert_post_op_invariants(
            "uninstall",
            mc.M3_REQ_FLAG_WBI_DROP,
            uninst_ok_res,
            g2._decode_guard_state(None),
            absent_drill,
            post_rollback_info={"present": False, "bytes": 0, "sha256": None},
            post_rescue_info={"present": True, "bytes": 7, "sha256": "bb" * 32},
        )

    # Candidate blocks physical transport before any USB/PMCA import.
    with pytest.raises(RuntimeError, match="locked offline"):
        with g2.Gate2M3Session():
            pytest.fail("physical transport was reachable")


def test_run_gate2_op_saves_corrupt_raw_m3_result_before_raising(tmp_path: Path):
    so_path, manifest_path = _make_worker_and_manifest(tmp_path)
    spec_path = _make_aspect6_spec(tmp_path, live_device_enabled=False)
    corrupt_raw = b"CORRUPT_RAW_RES_" + b"\xaa" * (mc.M3_RES_SIZE - 16)

    class _CorruptResChannel(FakeGate2CameraChannel):
        def _simulate_worker_dlopen(self) -> None:
            self.files.pop("/tmp/jiritsu/libJit.so", None)
            self.files["/tmp/jiritsu/a7c2_m3.res"] = corrupt_raw

    ch = _CorruptResChannel()
    out_dir = tmp_path / "corrupt_res_out"
    with g2.Gate2M3Session(_test_channel=ch, _test_camera=_FakeCamera()) as sess:
        with pytest.raises(ValueError, match="Bad result magic"):
            g2.run_gate2_op(
                sess,
                "status",
                out_dir,
                worker_so_path=so_path,
                manifest_path=manifest_path,
                bootin_shim_path=hm.BOOTIN_SHIM_PATH,
                aspect6_spec_path=spec_path,
                poll_timeout=2.0,
            )
    saved = out_dir / "raw_m3_result.bin"
    assert saved.exists() and saved.read_bytes() == corrupt_raw
    assert "/tmp/jiritsu/a7c2_m3.res" not in ch.files


@pytest.mark.parametrize("op", ["status", "uninstall", "install", "arm-drill"])
@pytest.mark.parametrize("state", [None, b"broken"])
def test_gate2_refuses_orphan_transaction(tmp_path: Path, op: str, state: bytes | None):
    so_path, manifest = _make_worker_and_manifest(tmp_path)
    spec = _make_aspect6_spec(tmp_path / "spec", live_device_enabled=False)
    channel = FakeGate2CameraChannel()
    if state is not None:
        channel.files[g2.GUARD_STATE_CAMERA_PATH] = state
    dangling = g2.GUARD_FORWARD_ARD_CAMERA_PATH + ".tmp"
    channel.files[dangling] = b"unfinished"
    out = tmp_path / "readback"
    with g2.Gate2M3Session(_test_channel=channel, _test_camera=_FakeCamera()) as session:
        with pytest.raises(RuntimeError, match="前置拦截"):
            g2.run_gate2_op(session, op, out, worker_so_path=so_path, manifest_path=manifest,
                            bootin_shim_path=hm.BOOTIN_SHIM_PATH, aspect6_spec_path=spec)
        assert session.staged_bytes_total == 0
    evidence = json.loads((out / "guard_state_readback.json").read_text())
    assert evidence["aborted_precheck"] and evidence["before"]["transaction_paths"] == [dangling]
    assert channel.files[dangling] == b"unfinished"


def test_gate2_preop_inactive_gate_and_uninstall_sen_smode_readback(tmp_path: Path):
    so_path, manifest_path = _make_worker_and_manifest(tmp_path)
    spec_path = _make_aspect6_spec(tmp_path / "spec", live_device_enabled=False)

    # 1. Pre-op inactive GuardState check blocks install / arm-drill / uninstall BEFORE staging libJit.so
    for idx, (op_name, bad_state) in enumerate(
        [
            ("arm-drill", at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1).to_bytes()),
            ("arm-drill", at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0).to_bytes()),
            ("arm-drill", b"CORRUPT_GUARD_STATE"),
            ("uninstall", at.GuardState(mode=at.MODE_RECOVERY_REQUIRED).to_bytes()),
            *(("uninstall", at.GuardState(mode=at.MODE_ROLLED_BACK, last_event=event).to_bytes())
              for event in (at.EVENT_ROLLBACK_FAILED, at.EVENT_FASTBOOT_DOUBLE_CRASH,
                            at.EVENT_FASTBOOT_RETRY_EXCEEDED, at.EVENT_FASTBOOT_RESCUE_TRIGGER)),
            ("install", at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1).to_bytes()),
            ("uninstall", at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0).to_bytes()),
            ("uninstall", at.GuardState(mode=at.MODE_DISABLED, flags=at.FLAG_PENDING_FORWARD).to_bytes()),
        ]
    ):
        decoded_state = g2._decode_guard_state(bad_state)
        if decoded_state["decoded"] and decoded_state["decoded"]["mode"] in (
            at.MODE_RECOVERY_REQUIRED, at.MODE_ROLLED_BACK
        ):
            status = g2._build_next_step_guidance("status", decoded_state, {"classification": "orig_41b"}, {})
            assert "卸载已锁定" in status
        ch = FakeGate2CameraChannel()
        ch.files["/usr/bin/bootin.real.elf"] = ch.stock_bootin_marker
        ch.files["/usr/bin/bootin.elf"] = hm.BOOTIN_SHIM_PATH.read_bytes()
        ch.files["/setting/a7c2_guard/state"] = bad_state
        ch.files["/setting/a7c2_guard/rollback/rollback.ard1"] = b"REAL_ROLLBACK_ARD1"
        out_dir = tmp_path / f"preblock_{idx}_{op_name}"
        with g2.Gate2M3Session(_test_channel=ch, _test_camera=_FakeCamera()) as sess:
            with pytest.raises(RuntimeError, match="前置拦截"):
                g2.run_gate2_op(
                    sess,
                    op_name,
                    out_dir,
                    worker_so_path=so_path,
                    manifest_path=manifest_path,
                    bootin_shim_path=hm.BOOTIN_SHIM_PATH,
                    aspect6_spec_path=spec_path,
                )
        # Worker was never staged/triggered and existing rollback.ard1 is untouched
        assert not any(cmd == 16 for cmd, _ in ch.commands)
        assert ch.files["/setting/a7c2_guard/rollback/rollback.ard1"] == b"REAL_ROLLBACK_ARD1"
        rb = json.loads((out_dir / "guard_state_readback.json").read_text(encoding="utf-8"))
        assert rb["aborted_precheck"] is True

    # 2. Uninstall during Layer 3 rescue (sen_armed + /setting/sen/smode="UU") reads back & verifies both absent
    ch_sen = FakeGate2CameraChannel()
    ch_sen.files["/usr/bin/bootin.real.elf"] = ch_sen.stock_bootin_marker
    ch_sen.files["/usr/bin/bootin.elf"] = hm.BOOTIN_SHIM_PATH.read_bytes()
    ch_sen.files["/setting/a7c2_guard/state"] = at.GuardState(
        mode=at.MODE_ROLLED_BACK, boot_pending=0
    ).to_bytes()
    ch_sen.files["/setting/a7c2_guard/sen_armed"] = b"1"
    ch_sen.files["/setting/sen/smode"] = b"UU"
    out_sen = tmp_path / "uninst_sen_ok"
    with g2.Gate2M3Session(_test_channel=ch_sen, _test_camera=_FakeCamera()) as sess:
        doc = g2.run_gate2_op(
            sess,
            "uninstall",
            out_sen,
            worker_so_path=so_path,
            manifest_path=manifest_path,
            bootin_shim_path=hm.BOOTIN_SHIM_PATH,
            aspect6_spec_path=spec_path,
        )
    assert doc["ok"] is True
    assert doc["readback"]["before"]["sen_armed"]["present"] is True
    assert doc["readback"]["after"]["sen_armed"]["present"] is False
    assert doc["readback"]["after"]["sen_smode"]["present"] is False
    assert "/setting/sen/smode" not in ch_sen.files

    # 3. Leftover sen_armed or sen_smode triggers post-op invariant failure
    base_uninst = {
        "staged_bytes_total": 18000,
        "result": {
            "self_unlinked": True,
            "euid_zero": True,
            "detached_child": True,
            "preload_absent": True,
            "jbusy_absent": True,
            "usr_ro_verified": True,
            "nonce_verified": True,
            "status_rc": 0,
            "step_failed": 0,
            "wbi_dropped": True,
            "wbi_mode_after": "0",
            "bootin_sha256": hm.STOCK_BOOTIN_SHA256,
            "bootin_real_present": False,
            "bootin_real_sha256": "00" * 32,
            "guard_state_present": False,
            "drill_target_present": False,
            "drill_target_sha256": "00" * 32,
        },
    }
    with pytest.raises(RuntimeError, match="sen_armed"):
        g2._assert_post_op_invariants(
            "uninstall",
            mc.M3_REQ_FLAG_WBI_DROP,
            base_uninst,
            g2._decode_guard_state(None),
            g2._classify_drill_target(None),
            post_sen_armed_info={"present": True, "bytes": 1, "sha256": "aa" * 32},
        )
    with pytest.raises(RuntimeError, match="smode"):
        g2._assert_post_op_invariants(
            "uninstall",
            mc.M3_REQ_FLAG_WBI_DROP,
            base_uninst,
            g2._decode_guard_state(None),
            g2._classify_drill_target(None),
            post_sen_armed_info={"present": False, "bytes": 0, "sha256": None},
            post_sen_smode_info={"present": True, "bytes": 2, "sha256": "bb" * 32},
        )
