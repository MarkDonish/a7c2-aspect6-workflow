"""Unit & real-20261123-live-baseline integration tests for guard/m3/tools/m3_host_manager.py."""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys
from typing import Any

import pytest

M3_DIR = Path(__file__).resolve().parent.parent
GUARD_DIR = M3_DIR.parent
for _p in (M3_DIR / "tools", GUARD_DIR / "tools", GUARD_DIR / "gate1/tools"):
    _ps = str(_p)
    if _ps not in sys.path:
        sys.path.insert(0, _ps)

import ard_tool as at  # noqa: E402
import m3_codec as mc  # noqa: E402
import m3_host_manager as hm  # noqa: E402


class MockM3JiritsuSession:
    """In-memory mock of Gate1ReadOnlySession Jiritsu transport (cmds 15, 16, 17, 18) for M3."""

    def __init__(
        self,
        *,
        auto_unlink_jit: bool = True,
        force_status_rc: int = 0,
        force_step_failed: int = 0,
    ) -> None:
        self.files: dict[str, bytes] = {
            "/usr/bin/bootin.elf": b"\x7fELF" + b"\x00" * (hm.STOCK_BOOTIN_SIZE - 4),
        }
        self.selected_path: str | None = None
        self.staged_bytes_total: int = 0
        self.auto_unlink_jit = auto_unlink_jit
        self.force_status_rc = force_status_rc
        self.force_step_failed = force_step_failed
        self.installed = False
        self.drill_armed = False

    def read_path(self, camera_path: str, missing: bool = False) -> bytes | None:
        data = self.files.get(camera_path)
        if data is None and not missing:
            raise RuntimeError(f"Path not found: {camera_path}")
        return data

    def _select_jiritsu(self, jiritsu_path: str) -> None:
        assert jiritsu_path.startswith("/tmp/jiritsu/")
        self.selected_path = jiritsu_path

    def _jiritsu(self, cmd: int, payload: bytes = b"", missing: bool = False) -> bytes | None:
        assert self.selected_path is not None
        target = self.selected_path
        if cmd == 16:
            assert payload.startswith(b"\x00\xff\x00")
            raw = payload[3:]
            self.files[target] = raw
            if target == "/tmp/jiritsu/libJit.so":
                self._simulate_worker_dlopen()
            return b""
        if cmd == 17:
            return self.files.get(target)
        if cmd == 18:
            assert payload == b"\x00\xff"
            self.files.pop(target, None)
            return b""
        raise ValueError(f"Unsupported mock Jiritsu cmd: {cmd}")

    def _simulate_worker_dlopen(self) -> None:
        if self.auto_unlink_jit:
            self.files.pop("/tmp/jiritsu/libJit.so", None)

        req_raw = self.files.get("/tmp/jiritsu/a7c2_m3.req")
        assert req_raw is not None, "a7c2_m3.req must be staged before libJit.so"
        req = mc.unpack_m3_request(req_raw)
        op = req["op"]

        flags = (
            mc.M3_RES_FLAG_PRELOAD_ABSENT
            | mc.M3_RES_FLAG_JBUSY_ABSENT
            | mc.M3_RES_FLAG_USR_RO_VERIFIED
        )
        if req["flags"] & mc.M3_REQ_FLAG_WBI_DROP:
            flags |= mc.M3_RES_FLAG_WBI_DROPPED

        drill_sha = b"\x00" * 32
        if op == mc.M3_OP_INSTALL_GUARD:
            assert "/tmp/jiritsu/a7c2_m3.shim" in self.files
            shim_data = self.files.pop("/tmp/jiritsu/a7c2_m3.shim")
            assert hashlib.sha256(shim_data).hexdigest() == hm.EXPECTED_BOOTIN_SHIM_SHA256
            self.installed = True
        elif op == mc.M3_OP_ARM_HARMLESS_DRILL:
            assert self.installed, "Guard must be installed before arming drill"
            assert "/tmp/jiritsu/a7c2_m3.ard" in self.files
            assert "/tmp/jiritsu/a7c2_m3.drill" in self.files
            ard_data = self.files.pop("/tmp/jiritsu/a7c2_m3.ard")
            drill_data = self.files.pop("/tmp/jiritsu/a7c2_m3.drill")
            assert hashlib.sha256(ard_data).hexdigest() == req["ard_sha256"]
            assert hashlib.sha256(drill_data).hexdigest() == req["drill_mut_sha256"]
            self.drill_armed = True
            drill_sha = hashlib.sha256(drill_data).digest()
        elif op == mc.M3_OP_UNINSTALL_GUARD:
            self.installed = False
            self.drill_armed = False

        if self.installed:
            flags |= mc.M3_RES_FLAG_BOOTIN_REAL_PRESENT | mc.M3_RES_FLAG_GUARD_STATE_PRESENT
            bootin_sz = hm.EXPECTED_BOOTIN_SHIM_SIZE
            bootin_sha = hm.EXPECTED_BOOTIN_SHIM_SHA256
            bootin_real_sz = hm.STOCK_BOOTIN_SIZE
            bootin_real_sha = hm.STOCK_BOOTIN_SHA256
        else:
            bootin_sz = hm.STOCK_BOOTIN_SIZE
            bootin_sha = hm.STOCK_BOOTIN_SHA256
            bootin_real_sz = 0
            bootin_real_sha = b"\x00" * 32

        if self.drill_armed:
            flags |= mc.M3_RES_FLAG_DRILL_TARGET_PRESENT

        res_bytes = mc.pack_m3_result(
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
            wbi_mode_after=b"0",
        )
        self.files["/tmp/jiritsu/a7c2_m3.res"] = res_bytes


def test_m3_live_device_disabled_lock_blocks_before_usb_import():
    assert hm.M3_LIVE_DEVICE_ENABLED is False
    before_usb_pmca = {
        mod for mod in sys.modules if mod.startswith("usb") or mod.startswith("pmca")
    }
    with pytest.raises(
        RuntimeError,
        match="M3_LIVE_DEVICE_ENABLED is False \\(locked offline\\); review M3 QEMU & live-baseline tests first",
    ):
        hm.ensure_live_device_enabled()

    with pytest.raises(
        RuntimeError,
        match="M3_LIVE_DEVICE_ENABLED is False \\(locked offline\\); review M3 QEMU & live-baseline tests first",
    ):
        hm.main(["--live"])

    after_usb_pmca = {
        mod for mod in sys.modules if mod.startswith("usb") or mod.startswith("pmca")
    }
    assert after_usb_pmca == before_usb_pmca, (
        "Zero new USB or PMCA modules may be imported during offline Milestone 3 execution"
    )
    import subprocess
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.path.insert(0, 'guard/m3/tools'); "
                "import m3_host_manager as hm; "
                "assert not any(m.startswith('usb') or m.startswith('pmca') for m in sys.modules)"
            ),
        ],
        cwd=str(GUARD_DIR.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_verify_gate1_full_baseline_real_20261123_dual_backup():
    report = hm.verify_gate1_full_baseline()
    assert report["ok"] is True
    assert report["serial_sha256"] == hm.PINNED_SERIAL_SHA256
    assert report["safety_checks_passed"] == 8
    assert report["safety_checks_total"] == 8
    assert report["cleanup_verified"] is True
    assert report["total_files_verified"] == 80
    assert report["core_binaries_verified"] == 6
    assert report["uxc_files_verified"] == 68
    assert report["mirror_verified"] is True
    assert report["mismatch_count"] == 0

    c1 = report["clean_caves_verified"]["cave1_clean"]
    c2 = report["clean_caves_verified"]["cave2_clean"]
    assert c1["file_start"] == 0x9C9A and c1["file_end"] == 0x20000
    assert c1["bytes"] == 90982 and c1["all_zero"] is True
    assert c2["file_start"] == 0x1101DA7 and c2["file_end"] == 0x1140B80
    assert c2["bytes"] == 257497 and c2["all_zero"] is True


def test_build_harmless_drill_bundle_shrink_and_sha256(tmp_path: Path):
    bundle = hm.build_harmless_drill_bundle(work_dir=tmp_path)
    assert bundle["target_path"] == "/setting/a7c2_guard/drill_target.bin"
    assert bundle["drill_orig_size"] == 41
    assert bundle["drill_mut_size"] == 64
    assert bundle["ard_size"] < 256
    assert bundle["self_test_restored"] is True
    assert bundle["self_test_restored_size"] == 41
    assert bundle["self_test_restored_sha256"] == bundle["drill_orig_sha256"]

    st_disabled = at.GuardState.from_bytes(bundle["disabled_state_bytes"])
    assert st_disabled.mode == at.MODE_DISABLED
    assert st_disabled.boot_pending == 0

    st_drill = at.GuardState.from_bytes(bundle["drill_state_bytes"])
    assert st_drill.mode == at.MODE_FLASH_DELTA
    assert st_drill.boot_pending == 1
    assert st_drill.max_rollback_retry == 2
    assert st_drill.flags == at.FLAG_WBI_DROP
    assert st_drill.health_delay_sec == 25


def test_verify_live_20261123_reverse_delta_preservation_real_binaries(tmp_path: Path):
    res = hm.verify_live_20261123_reverse_delta_preservation(work_dir=tmp_path)
    assert res["ok"] is True
    assert res["ard_total_bytes"] < 4096

    restored = res["restored_files"]
    assert (
        restored["/usr/lib/appFw.so"]["sha256"]
        == "eaad807602ba2e9a97675b1d28624a7dd6096a231b900597b1670614c49a1091"
    )
    assert (
        restored["/cp/cpapp-b.bin"]["sha256"]
        == "3b2454be230f7b155a986651336c628de7d3172dddf6b7bbcd7da064d6f2600b"
    )
    assert (
        restored["/usr/share/app/image_00_32_IPSX.uxc"]["sha256"]
        == "0c71a16edd6066e1c65a853ab216c9f4e4f17a23d714fb2793cc07fcfb3fcba4"
    )
    assert (
        restored["/usr/share/app/string_english_horizontal.uxc"]["sha256"]
        == "2b583d3d45def3bcabb67dc93534aeeeda9b8f7398b1b401293fc32fa03ea3a4"
    )
    assert (
        restored["/usr/share/app/string_simplifiedchinese_horizontal.uxc"]["sha256"]
        == "22b70502a911e3266a2ee017aa41afee42bedbc39d3c9e74d618ea1e509e1088"
    )

    assert res["custom_looks_preserved"] == {
        "0x200ab2c": "GR4 CineG",
        "0x200ab2d": "Classic Chrome",
        "0x200ab2e": "M Smooth",
        "0x200ab2f": "GR4 CineY",
        "0x200ab30": "Polaroid",
        "0x200ab31": "GR Negative Film",
    }


def test_full_4_op_mocked_session_lifecycle_and_failure_cleanup():
    session = MockM3JiritsuSession()
    fake_worker_so = b"\x7fELF_FAKE_M3_WORKER" + (b"\x00" * 16900)

    # 1. M3_OP_STATUS_VERIFY
    r_status = hm.run_m3_session_op(
        session,
        mc.M3_OP_STATUS_VERIFY,
        worker_so_bytes=fake_worker_so,
    )
    assert r_status["result"]["status_ok"] is True
    assert r_status["result"]["bootin_real_present"] is False
    assert r_status["staged_bytes_total"] <= hm.MAX_M3_STAGE_BUDGET_BYTES
    assert all(
        v in ("absent", "deleted_and_verified_absent")
        for v in r_status["cleanup_status"].values()
    )

    # 2. M3_OP_INSTALL_GUARD
    r_install = hm.run_m3_session_op(
        session,
        mc.M3_OP_INSTALL_GUARD,
        worker_so_bytes=fake_worker_so,
    )
    assert r_install["result"]["status_ok"] is True
    assert r_install["result"]["bootin_real_present"] is True
    assert r_install["result"]["guard_state_present"] is True
    assert r_install["result"]["bootin_sha256"] == hm.EXPECTED_BOOTIN_SHIM_SHA256
    assert r_install["result"]["bootin_real_sha256"] == hm.STOCK_BOOTIN_SHA256
    assert r_install["staged_bytes_total"] <= hm.MAX_M3_STAGE_BUDGET_BYTES

    # 3. M3_OP_ARM_HARMLESS_DRILL
    r_drill = hm.run_m3_session_op(
        session,
        mc.M3_OP_ARM_HARMLESS_DRILL,
        worker_so_bytes=fake_worker_so,
    )
    assert r_drill["result"]["status_ok"] is True
    assert r_drill["result"]["drill_target_present"] is True
    assert (
        r_drill["result"]["drill_target_sha256"]
        == hashlib.sha256(hm.DRILL_MUT_BYTES).hexdigest()
    )
    assert r_drill["staged_bytes_total"] <= hm.MAX_M3_STAGE_BUDGET_BYTES

    # 4. M3_OP_UNINSTALL_GUARD
    r_uninst = hm.run_m3_session_op(
        session,
        mc.M3_OP_UNINSTALL_GUARD,
        worker_so_bytes=fake_worker_so,
    )
    assert r_uninst["result"]["status_ok"] is True
    assert r_uninst["result"]["bootin_real_present"] is False
    assert r_uninst["result"]["bootin_sha256"] == hm.STOCK_BOOTIN_SHA256
    assert r_uninst["staged_bytes_total"] <= hm.MAX_M3_STAGE_BUDGET_BYTES

    # 5. Non-zero status_rc error reporting + guaranteed temp cleanup + forensic m3_output attached
    fail_session = MockM3JiritsuSession(force_status_rc=-17, force_step_failed=4)
    with pytest.raises(RuntimeError, match="status_rc=-17, step_failed=4") as exc_info:
        hm.run_m3_session_op(
            fail_session,
            mc.M3_OP_INSTALL_GUARD,
            worker_so_bytes=fake_worker_so,
        )
    assert hasattr(exc_info.value, "m3_output")
    assert exc_info.value.m3_output["result"]["status_rc"] == -17
    assert len(exc_info.value.m3_output["raw_result_bytes"]) == mc.M3_RES_SIZE
    assert not any(
        k.startswith("/tmp/jiritsu/") for k in fail_session.files
    ), "All /tmp/jiritsu temps must be cleaned up even on worker error"

    # 5b. raise_on_worker_error=False returns diagnostic payload intact after cleanup
    diag_session = MockM3JiritsuSession(force_status_rc=-16, force_step_failed=16)
    diag_out = hm.run_m3_session_op(
        diag_session,
        mc.M3_OP_INSTALL_GUARD,
        worker_so_bytes=fake_worker_so,
        raise_on_worker_error=False,
    )
    assert diag_out["result"]["status_rc"] == -16
    assert len(diag_out["raw_result_bytes"]) == mc.M3_RES_SIZE
    assert not any(k.startswith("/tmp/jiritsu/") for k in diag_session.files)

    # 5c. Unhealthy USB session skips cleanup and preserves root exception unmasked
    class _DroppingSession(MockM3JiritsuSession):
        def __init__(self) -> None:
            super().__init__()
            self.healthy = True
            self.cleanup_called = False

        def read_path(self, camera_path: str, missing: bool = False) -> bytes | None:
            if camera_path == "/tmp/jiritsu/a7c2_m3.res":
                self.healthy = False
                raise TimeoutError("usb_dock_dropped_root")
            return super().read_path(camera_path, missing=missing)

        def delete_m3_temp(self, _name: str) -> None:
            self.cleanup_called = True
            raise RuntimeError("cleanup_must_not_mask_root")

    drop_sess = _DroppingSession()
    with pytest.raises(TimeoutError, match="usb_dock_dropped_root"):
        hm.run_m3_session_op(
            drop_sess,
            mc.M3_OP_STATUS_VERIFY,
            worker_so_bytes=fake_worker_so,
            poll_interval=0.01,
        )
    assert drop_sess.cleanup_called is False

    # 6. Missing self-unlink raises RuntimeError and still cleans up
    no_unlink_session = MockM3JiritsuSession(auto_unlink_jit=False)
    with pytest.raises(RuntimeError, match="did not self-unlink immediately"):
        hm.run_m3_session_op(
            no_unlink_session,
            mc.M3_OP_STATUS_VERIFY,
            worker_so_bytes=fake_worker_so,
        )
    assert not any(k.startswith("/tmp/jiritsu/") for k in no_unlink_session.files)

    # 7. Budget overflow check (> 40,960 B)
    oversized_worker = b"\x7fELF" + (b"\x00" * hm.MAX_M3_STAGE_BUDGET_BYTES)
    budget_session = MockM3JiritsuSession()
    with pytest.raises(RuntimeError, match="budget exceeded"):
        hm.run_m3_session_op(
            budget_session,
            mc.M3_OP_STATUS_VERIFY,
            worker_so_bytes=oversized_worker,
        )
    assert not any(k.startswith("/tmp/jiritsu/") for k in budget_session.files)


def test_backup_verifier_rejects_single_copy_and_path_traversal(tmp_path):
    import json
    with pytest.raises(ValueError, match="independent"):
        hm.verify_gate1_full_baseline(hm.GATE1_FULL_PRIMARY, None)
    with pytest.raises(ValueError, match="distinct"):
        hm.verify_gate1_full_baseline(hm.GATE1_FULL_PRIMARY, hm.GATE1_FULL_PRIMARY / "original")
    doc = json.loads((hm.GATE1_FULL_PRIMARY / "gate1_manifest.json").read_text())
    files = doc["phase_a_backups"]["files"]
    files["../escape"] = files.pop("bootin.elf")
    (tmp_path / "gate1_manifest.json").write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="file names"):
        hm.verify_gate1_full_baseline(tmp_path, hm.GATE1_FULL_MIRROR)
