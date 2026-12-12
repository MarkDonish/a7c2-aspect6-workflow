"""Offline ELF/Capstone audit, ABI codec unit tests, and real Sony A7C2 2.01 kernel (4.9.337-scel+)
QEMU 4-stage lifecycle & negative safety tests for Milestone 3 Guard Worker."""
from __future__ import annotations

import errno
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import pytest

M3_DIR = Path(__file__).resolve().parent.parent
GUARD_DIR = M3_DIR.parent
PHASE1_ROOT = GUARD_DIR.parent
SCRIPTS_DIR = PHASE1_ROOT / "scripts"

sys.path.insert(0, str(M3_DIR / "tools"))
sys.path.insert(0, str(GUARD_DIR / "tools"))
sys.path.insert(0, str(GUARD_DIR / "gate1/tools"))
sys.path.insert(0, str(SCRIPTS_DIR))

import ard_tool as at  # noqa: E402
import build_m3_worker as bm3  # noqa: E402
import build_shim  # noqa: E402
from extract_targets import Ext2Reader  # noqa: E402
import m3_codec as mc  # noqa: E402
import m3_host_manager as hm  # noqa: E402
import run_sony_kernel_qemu as rk  # noqa: E402
from run_sony_kernel_qemu import (  # noqa: E402
    CpioEntry,
    PART_DIR,
    SHIM_ELF,
    build_base_entries,
    build_cpio_newc,
    build_patched_dtb,
    ensure_sony_assets,
)


def _worker_bytes(manifest: dict) -> bytes:
    p = Path(manifest["m3_guard_worker_so"]["path"])
    return (p if p.is_absolute() else PHASE1_ROOT / p).read_bytes()


def _extract_libdl_from_nflasha7() -> bytes:
    with Ext2Reader(PART_DIR / "nflasha7") as a7:
        w7 = a7.walk()
        return a7.read_file_bytes(a7.read_inode(w7["/lib/libdl-2.25.so"]["ino"]))


def _boot_sony_kernel_with_libdl(
    init_script: str,
    extra_files: list[tuple[str, bytes, int]],
    timeout_sec: int = 45,
) -> rk.QemuBootResult:
    qemu = rk.shutil.which("qemu-system-aarch64") or str(rk.QEMU_BIN)
    if not Path(qemu).exists():
        raise FileNotFoundError(f"Missing qemu-system-aarch64 at {qemu}")

    vmlinux_path, rt_files = ensure_sony_assets()
    libdl_bytes = _extract_libdl_from_nflasha7()

    entries = build_base_entries(rt_files, init_script, shim_elf=None, extra_files=extra_files)
    S_IFREG = 0o100000
    S_IFLNK = 0o120000
    entries.append(CpioEntry("lib/libdl-2.25.so", S_IFREG | 0o755, libdl_bytes))
    entries.append(CpioEntry("lib/libdl.so.2", S_IFLNK | 0o777, b"libdl-2.25.so"))

    cpio_bytes = build_cpio_newc(entries)

    with tempfile.TemporaryDirectory(prefix="a7c2_m3_qemu_") as td:
        td_path = Path(td)
        initrd_path = td_path / "initramfs.cpio"
        initrd_path.write_bytes(cpio_bytes)
        dtb_path, bootargs = build_patched_dtb(len(cpio_bytes), td_path / "virt.dtb")

        cmd = [
            qemu,
            "-machine",
            "virt,secure=off",
            "-cpu",
            "cortex-a35",
            "-smp",
            "1",
            "-m",
            "24576",
            "-nodefaults",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-nic",
            "none",
            "-no-reboot",
            "-device",
            f"loader,file={dtb_path},addr=0x400002000",
            "-device",
            f"loader,file={vmlinux_path},addr=0x400080000,force-raw=on",
            "-device",
            f"loader,file={initrd_path},addr=0x440000000,force-raw=on",
            "-device",
            "loader,addr=0x400080000,cpu-num=0",
            "-kernel",
            str(vmlinux_path),
            "-initrd",
            str(initrd_path),
            "-append",
            bootargs,
        ]

        return rk.run_qemu_process(cmd, timeout_sec=float(timeout_sec))


def _extract_res_bytes(log: str, tag: str) -> bytes:
    m = re.search(rf"M3_RES_HEX_{re.escape(tag)}=([0-9a-fA-F]{{408}})", log)
    assert m is not None, f"Missing M3_RES_HEX_{tag} in log:\n{log[-3000:]}"
    return bytes.fromhex(m.group(1))


@pytest.fixture(scope="module")
def built_m3() -> tuple[dict, bytes, bytes]:
    assert rk.QEMU_BIN.exists(), f"Missing {rk.QEMU_BIN}"
    assert rk.DTC_BIN.exists(), f"Missing {rk.DTC_BIN}"
    if not SHIM_ELF.exists():
        build_shim.build()
    shim_bytes = SHIM_ELF.read_bytes()
    assert len(shim_bytes) <= build_shim.MAX_ELF_BYTES

    manifest = bm3.build()
    so_info = manifest["m3_guard_worker_so"]
    assert so_info["bytes"] <= 32768
    assert so_info["dt_needed"] == []
    assert so_info["undef_syms"] == []
    assert so_info["rela_count"] == 0

    harness_bytes, _h_info = bm3.compile_m3_dlopen_harness_bytes()
    return manifest, shim_bytes, harness_bytes


def test_m3_codec_request_and_result_roundtrip():
    assert mc.M3_TEMP_ALLOWLIST == frozenset({
        "libJit.so",
        "a7c2_m3.req",
        "a7c2_m3.shim",
        "a7c2_m3.ard",
        "a7c2_m3.drill",
        "a7c2_m3.tmp",
        "a7c2_m3.res",
    })

    nonce = b"m3_nonce_0000001"
    stock_sha = hashlib.sha256(b"stock_bootin").hexdigest()
    shim_sha = hashlib.sha256(b"shim_bootin").hexdigest()
    st_bytes = at.GuardState(mode=at.MODE_DISABLED, boot_pending=0).to_bytes()

    req_raw = mc.pack_m3_request(
        op=mc.M3_OP_INSTALL_GUARD,
        flags=mc.M3_REQ_FLAG_WBI_DROP,
        nonce=nonce,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
        state_payload=st_bytes,
    )
    assert len(req_raw) == 276

    unpacked_req = mc.unpack_m3_request(req_raw)
    assert unpacked_req["magic"] == "A7M3Q001"
    assert unpacked_req["version"] == 1
    assert unpacked_req["op"] == mc.M3_OP_INSTALL_GUARD
    assert unpacked_req["flags"] == mc.M3_REQ_FLAG_WBI_DROP
    assert unpacked_req["nonce"] == nonce
    assert unpacked_req["expected_stock_bootin_sha256"] == stock_sha
    assert unpacked_req["expected_shim_sha256"] == shim_sha
    assert unpacked_req["state_payload"] == st_bytes

    corrupt_req = bytearray(req_raw)
    corrupt_req[-1] ^= 0x55
    with pytest.raises(ValueError, match="CRC-32 mismatch"):
        mc.unpack_m3_request(bytes(corrupt_req))

    res_raw = mc.pack_m3_result(
        op=mc.M3_OP_INSTALL_GUARD,
        status_rc=0,
        step_failed=0,
        unlink_rc=0,
        parent_pid=200,
        child_pid=201,
        euid=0,
        flags=(
            mc.M3_RES_FLAG_PRELOAD_ABSENT
            | mc.M3_RES_FLAG_JBUSY_ABSENT
            | mc.M3_RES_FLAG_USR_RO_VERIFIED
            | mc.M3_RES_FLAG_WBI_DROPPED
            | mc.M3_RES_FLAG_BOOTIN_REAL_PRESENT
            | mc.M3_RES_FLAG_GUARD_STATE_PRESENT
        ),
        nonce=nonce,
        usr_free_bytes=64 * 1024 * 1024,
        setting_free_bytes=8 * 1024 * 1024,
        bootin_size=10672,
        bootin_real_size=4096,
        bootin_sha256=shim_sha,
        bootin_real_sha256=stock_sha,
        wbi_mode_before="2",
        wbi_mode_after="0",
    )
    assert len(res_raw) == 204

    parsed_res = mc.parse_m3_result(res_raw, expected_nonce=nonce)
    # Ensure parsed_res is 100% JSON-serializable
    json.dumps(parsed_res)
    assert parsed_res["status_rc"] == 0
    assert parsed_res["usr_ro_verified"] is True
    assert parsed_res["wbi_dropped"] is True
    assert parsed_res["bootin_real_present"] is True
    assert parsed_res["guard_state_present"] is True
    assert parsed_res["bootin_sha256"] == shim_sha
    assert parsed_res["bootin_real_sha256"] == stock_sha

    md = mc.render_m3_result_markdown(parsed_res)
    assert "# Milestone 3 Guard Worker Result Report" in md
    assert "M3_OP_INSTALL_GUARD" in md
    assert shim_sha in md

    with pytest.raises(ValueError, match="Nonce mismatch"):
        mc.parse_m3_result(res_raw, expected_nonce=b"wrong_nonce_0000")

    corrupt_res = bytearray(res_raw)
    corrupt_res[-1] ^= 0xFF
    with pytest.raises(ValueError, match="CRC-32 mismatch"):
        mc.parse_m3_result(bytes(corrupt_res), expected_nonce=nonce)


def test_run_qemu_process_enforces_hard_timeout_without_output():
    t0 = time.monotonic()
    res = rk.run_qemu_process(["/bin/sh", "-c", "sleep 30"], timeout_sec=1.0)
    elapsed = time.monotonic() - t0
    assert res.timed_out is True
    assert elapsed < 3.5


def test_m3_worker_full_4_stage_lifecycle_real_sony_kernel_qemu(
    built_m3: tuple[dict, bytes, bytes],
    tmp_path: Path,
):
    manifest, shim_bytes, harness_bytes = built_m3
    worker_so_bytes = _worker_bytes(manifest)

    stock_bootin_bytes = (
        b"#!/bin/busybox sh\n"
        b'echo "STOCK_BOOTIN_EXECUTED argv=[$*]"\n'
        + b"#STOCK_PAD_" * 250
        + b"\n"
    )
    stock_sha = hashlib.sha256(stock_bootin_bytes).hexdigest()
    shim_sha = hashlib.sha256(shim_bytes).hexdigest()

    # Harmless self-rescue drill payloads (41 B original vs 64 B mutated)
    drill_orig_bytes = b"A7C2_M3_HARMLESS_DRILL_ORIGINAL_41_BYTES\n"
    assert len(drill_orig_bytes) == 41
    drill_mut_bytes = b"A7C2_M3_HARMLESS_DRILL_MUTATED_64_BYTES_SHOULD_ROLLBACK_CLEANLY\n"
    assert len(drill_mut_bytes) == 64

    drill_orig_sha = hashlib.sha256(drill_orig_bytes).hexdigest()
    drill_mut_sha = hashlib.sha256(drill_mut_bytes).hexdigest()

    orig_file = tmp_path / "drill_orig.bin"
    mut_file = tmp_path / "drill_mut.bin"
    ard_file = tmp_path / "rollback.ard1"
    orig_file.write_bytes(drill_orig_bytes)
    mut_file.write_bytes(drill_mut_bytes)
    at.pack_ard(
        [at.ArdInputSpec("/setting/a7c2_guard/drill_target.bin", orig_file, mut_file, 0)],
        ard_file,
    )
    ard_bytes = ard_file.read_bytes()
    ard_sha = hashlib.sha256(ard_bytes).hexdigest()

    # Stage 1 request: M3_OP_STATUS_VERIFY
    nonce1 = b"m3_stage1_verify"
    req1 = mc.pack_m3_request(
        op=mc.M3_OP_STATUS_VERIFY,
        flags=0,
        nonce=nonce1,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
    )

    # Stage 2 request: M3_OP_INSTALL_GUARD
    nonce2 = b"m3_stage2_instal"
    state_disabled = at.GuardState(
        mode=at.MODE_DISABLED,
        boot_pending=0,
        max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP,
        health_delay_sec=25,
    ).to_bytes()
    req2 = mc.pack_m3_request(
        op=mc.M3_OP_INSTALL_GUARD,
        flags=mc.M3_REQ_FLAG_WBI_DROP,
        nonce=nonce2,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
        state_payload=state_disabled,
    )

    # Stage 3 request: M3_OP_ARM_HARMLESS_DRILL
    nonce3 = b"m3_stage3_drill_"
    state_armed_drill = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=1,
        rollback_attempts=0,
        max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP,
        health_delay_sec=25,
    ).to_bytes()
    req3 = mc.pack_m3_request(
        op=mc.M3_OP_ARM_HARMLESS_DRILL,
        flags=mc.M3_REQ_FLAG_WBI_DROP,
        nonce=nonce3,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
        state_payload=state_armed_drill,
        ard_size=len(ard_bytes),
        ard_sha256=ard_sha,
        drill_orig_size=len(drill_orig_bytes),
        drill_orig_sha256=drill_orig_sha,
        drill_mut_size=len(drill_mut_bytes),
        drill_mut_sha256=drill_mut_sha,
    )

    # Stage 3b request: M3_OP_STATUS_VERIFY after bootin_shim.elf auto-rollback
    nonce3b = b"m3_stage3b_post_"
    req3b = mc.pack_m3_request(
        op=mc.M3_OP_STATUS_VERIFY,
        flags=0,
        nonce=nonce3b,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
    )

    # Stage 4 request: M3_OP_UNINSTALL_GUARD
    nonce4 = b"m3_stage4_uninst"
    req4 = mc.pack_m3_request(
        op=mc.M3_OP_UNINSTALL_GUARD,
        flags=mc.M3_REQ_FLAG_WBI_DROP,
        nonce=nonce4,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
    )

    expected_rolled_back_state = at.GuardState(
        mode=at.MODE_ROLLED_BACK,
        boot_pending=0,
        rollback_attempts=0,
        max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP,
        health_delay_sec=25,
        last_event=at.EVENT_ROLLED_BACK,
        last_errno=0,
        boot_count=1,
    ).to_bytes()

    extra_files: list[tuple[str, bytes, int]] = [
        ("sbin/m3_dlopen_harness.elf", harness_bytes, 0o755),
        ("extra/m3_guard_worker.so", worker_so_bytes, 0o755),
        ("extra/stock_bootin.elf", stock_bootin_bytes, 0o755),
        ("extra/bootin_shim.elf", shim_bytes, 0o755),
        ("extra/rollback.ard1", ard_bytes, 0o644),
        ("extra/drill_orig.bin", drill_orig_bytes, 0o644),
        ("extra/drill_mut.bin", drill_mut_bytes, 0o644),
        ("extra/expected_rb.state", expected_rolled_back_state, 0o644),
        ("extra/req1.bin", req1, 0o644),
        ("extra/req2.bin", req2, 0o644),
        ("extra/req3.bin", req3, 0o644),
        ("extra/req3b.bin", req3b, 0o644),
        ("extra/req4.bin", req4, 0o644),
    ]

    init_sh = """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /setting
mount -t tmpfs tmpfs /usr

mkdir -p /usr/bin /tmp/jiritsu /setting
cp /extra/stock_bootin.elf /usr/bin/bootin.elf
chmod 555 /usr/bin/bootin.elf
mount -o remount,ro /usr

# --- STAGE 1: M3_OP_STATUS_VERIFY ---
cp /extra/m3_guard_worker.so /tmp/jiritsu/libJit.so
cp /extra/req1.bin /tmp/jiritsu/a7c2_m3.req
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf S1
echo "S1_HARNESS_RC=$?"

# --- STAGE 2: M3_OP_INSTALL_GUARD ---
cp /extra/m3_guard_worker.so /tmp/jiritsu/libJit.so
cp /extra/req2.bin /tmp/jiritsu/a7c2_m3.req
cp /extra/bootin_shim.elf /tmp/jiritsu/a7c2_m3.shim
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf S2
echo "S2_HARNESS_RC=$?"
[ ! -e /tmp/jiritsu/a7c2_m3.shim ] && echo "S2_SHIM_STAGING_CLEANED=1"
(/usr/bin/bootin.elf stage2_arg)
echo "S2_BOOTIN_EXEC_RC=$?"

# --- STAGE 3: M3_OP_ARM_HARMLESS_DRILL + SIMULATED NEXT BOOT ---
cp /extra/m3_guard_worker.so /tmp/jiritsu/libJit.so
cp /extra/req3.bin /tmp/jiritsu/a7c2_m3.req
cp /extra/rollback.ard1 /tmp/jiritsu/a7c2_m3.ard
cp /extra/drill_mut.bin /tmp/jiritsu/a7c2_m3.drill
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf S3
echo "S3_HARNESS_RC=$?"
[ ! -e /tmp/jiritsu/a7c2_m3.ard ] && [ ! -e /tmp/jiritsu/a7c2_m3.drill ] && echo "S3_STAGING_CLEANED=1"

# Execute /usr/bin/bootin.elf (bootin_shim.elf) to trigger automatic ARD1 rollback of drill_target.bin!
(/usr/bin/bootin.elf drill_boot)
echo "S3_SHIM_ROLLBACK_EXEC_RC=$?"
if cmp /setting/a7c2_guard/drill_target.bin /extra/drill_orig.bin; then
    echo "S3_DRILL_TARGET_RESTORED_41B_EXACT=1"
else
    echo "S3_DRILL_TARGET_MISMATCH"
fi
if cmp /setting/a7c2_guard/state /extra/expected_rb.state; then
    echo "S3_GUARD_STATE_ROLLED_BACK_EXACT=1"
else
    echo "S3_GUARD_STATE_MISMATCH"
fi

# --- STAGE 3B: M3_OP_STATUS_VERIFY AFTER ROLLBACK ---
cp /extra/m3_guard_worker.so /tmp/jiritsu/libJit.so
cp /extra/req3b.bin /tmp/jiritsu/a7c2_m3.req
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf S3B
echo "S3B_HARNESS_RC=$?"

# --- STAGE 4: M3_OP_UNINSTALL_GUARD ---
printf 'stale-forward' > /setting/a7c2_guard/forward.ard1
printf 'stale-temp' > /setting/a7c2_guard/forward.ard1.tmp
cp /extra/m3_guard_worker.so /tmp/jiritsu/libJit.so
cp /extra/req4.bin /tmp/jiritsu/a7c2_m3.req
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf S4
echo "S4_HARNESS_RC=$?"
if cmp /usr/bin/bootin.elf /extra/stock_bootin.elf; then
    echo "S4_BOOTIN_RESTORED_STOCK_EXACT=1"
fi
[ ! -e /usr/bin/bootin.real.elf ] && echo "S4_BOOTIN_REAL_REMOVED=1"
[ ! -e /setting/a7c2_guard/forward.ard1 ] && [ ! -e /setting/a7c2_guard/forward.ard1.tmp ] && echo "S4_FORWARD_FILES_CLEANED=1"
[ ! -e /setting/a7c2_guard/state ] && [ ! -e /setting/a7c2_guard/drill_target.bin ] && [ ! -e /setting/a7c2_guard/rollback/rollback.ard1 ] && echo "S4_GUARD_FILES_CLEANED=1"
(/usr/bin/bootin.elf post_uninstall_arg)
echo "S4_BOOTIN_EXEC_RC=$?"

poweroff -f
"""

    res = _boot_sony_kernel_with_libdl(init_sh, extra_files=extra_files, timeout_sec=50)
    assert not res.timed_out, f"QEMU timed out!\n{res.log[-3000:]}"
    assert res.saw_power_down, f"Missing power down!\n{res.log[-3000:]}"

    # Verify Stage 1: M3_OP_STATUS_VERIFY
    assert "S1_HARNESS_RC=0" in res.log
    r1 = mc.parse_m3_result(_extract_res_bytes(res.log, "S1"), expected_nonce=nonce1)
    assert r1["op"] == mc.M3_OP_STATUS_VERIFY
    assert r1["status_rc"] == 0
    assert r1["step_failed"] == 0
    assert r1["unlink_rc"] == 0
    assert r1["usr_ro_verified"] is True
    assert r1["preload_absent"] is True
    assert r1["jbusy_absent"] is True
    assert r1["bootin_real_present"] is False
    assert r1["guard_state_present"] is False
    assert r1["drill_target_present"] is False
    assert r1["bootin_size"] == len(stock_bootin_bytes)
    assert r1["bootin_sha256"] == stock_sha

    # Verify Stage 2: M3_OP_INSTALL_GUARD
    assert "S2_HARNESS_RC=0" in res.log
    assert "S2_SHIM_STAGING_CLEANED=1" in res.log
    assert "STOCK_BOOTIN_EXECUTED argv=[stage2_arg]" in res.log
    r2 = mc.parse_m3_result(_extract_res_bytes(res.log, "S2"), expected_nonce=nonce2)
    assert r2["op"] == mc.M3_OP_INSTALL_GUARD
    assert r2["status_rc"] == 0
    assert r2["step_failed"] == 0
    assert r2["unlink_rc"] == 0
    assert r2["usr_ro_verified"] is True
    assert r2["wbi_dropped"] is True
    assert r2["bootin_real_present"] is True
    assert r2["guard_state_present"] is True
    assert r2["drill_target_present"] is False
    assert r2["bootin_size"] == len(shim_bytes)
    assert r2["bootin_sha256"] == shim_sha
    assert r2["bootin_real_size"] == len(stock_bootin_bytes)
    assert r2["bootin_real_sha256"] == stock_sha

    # Verify Stage 3: M3_OP_ARM_HARMLESS_DRILL + bootin_shim.elf automatic ARD1 self-rescue
    assert "S3_HARNESS_RC=0" in res.log
    assert "S3_STAGING_CLEANED=1" in res.log
    r3 = mc.parse_m3_result(_extract_res_bytes(res.log, "S3"), expected_nonce=nonce3)
    assert r3["op"] == mc.M3_OP_ARM_HARMLESS_DRILL
    assert r3["status_rc"] == 0
    assert r3["step_failed"] == 0
    assert r3["unlink_rc"] == 0
    assert r3["usr_ro_verified"] is True
    assert r3["wbi_dropped"] is True
    assert r3["bootin_real_present"] is True
    assert r3["guard_state_present"] is True
    assert r3["drill_target_present"] is True
    assert r3["drill_target_sha256"] == drill_mut_sha

    # Verify bootin_shim.elf automatically rolled back drill_target.bin from 64 B -> 41 B original
    assert "STOCK_BOOTIN_EXECUTED argv=[drill_boot]" in res.log
    assert "S3_DRILL_TARGET_RESTORED_41B_EXACT=1" in res.log
    assert "S3_GUARD_STATE_ROLLED_BACK_EXACT=1" in res.log

    assert "S3B_HARNESS_RC=0" in res.log
    r3b = mc.parse_m3_result(_extract_res_bytes(res.log, "S3B"), expected_nonce=nonce3b)
    assert r3b["status_rc"] == 0
    assert r3b["usr_ro_verified"] is True
    assert r3b["drill_target_present"] is True
    assert r3b["drill_target_sha256"] == drill_orig_sha

    # Verify Stage 4: M3_OP_UNINSTALL_GUARD
    assert "S4_HARNESS_RC=0" in res.log
    assert "S4_BOOTIN_RESTORED_STOCK_EXACT=1" in res.log
    assert "S4_BOOTIN_REAL_REMOVED=1" in res.log
    assert "S4_FORWARD_FILES_CLEANED=1" in res.log
    assert "S4_GUARD_FILES_CLEANED=1" in res.log
    assert "STOCK_BOOTIN_EXECUTED argv=[post_uninstall_arg]" in res.log
    r4 = mc.parse_m3_result(_extract_res_bytes(res.log, "S4"), expected_nonce=nonce4)
    assert r4["op"] == mc.M3_OP_UNINSTALL_GUARD
    assert r4["status_rc"] == 0
    assert r4["step_failed"] == 0
    assert r4["unlink_rc"] == 0
    assert r4["usr_ro_verified"] is True
    assert r4["wbi_dropped"] is True
    assert r4["bootin_real_present"] is False
    assert r4["guard_state_present"] is False
    assert r4["drill_target_present"] is False
    assert r4["bootin_size"] == len(stock_bootin_bytes)
    assert r4["bootin_sha256"] == stock_sha
    assert r4["bootin_real_size"] == 0
    assert r4["bootin_real_sha256"] == "00" * 32


def test_m3_worker_negative_safety_aborts_cleanly_real_sony_kernel_qemu(
    built_m3: tuple[dict, bytes, bytes],
):
    manifest, shim_bytes, harness_bytes = built_m3
    worker_so_bytes = _worker_bytes(manifest)

    stock_bootin_bytes = b"#!/bin/busybox sh\necho STOCK_BOOTIN\n" + b"S" * 1024
    stock_sha = hashlib.sha256(stock_bootin_bytes).hexdigest()
    wrong_stock_sha = hashlib.sha256(b"WRONG_STOCK_BINARY").hexdigest()
    shim_sha = hashlib.sha256(shim_bytes).hexdigest()
    state_disabled = at.GuardState(mode=at.MODE_DISABLED, boot_pending=0).to_bytes()

    # Negative Case A: Wrong expected_stock_bootin_sha256 aborts M3_OP_INSTALL_GUARD at step 12
    nonce_neg1 = b"m3_neg1_wrongsha"
    req_neg1 = mc.pack_m3_request(
        op=mc.M3_OP_INSTALL_GUARD,
        flags=mc.M3_REQ_FLAG_WBI_DROP,
        nonce=nonce_neg1,
        expected_stock_bootin_sha256=wrong_stock_sha,
        expected_shim_sha256=shim_sha,
        state_payload=state_disabled,
    )

    # Negative Case B: Corrupt request CRC-32 rejected at step 2
    nonce_neg2 = b"m3_neg2_badcrc32"
    req_neg2_ba = bytearray(
        mc.pack_m3_request(
            op=mc.M3_OP_INSTALL_GUARD,
            flags=0,
            nonce=nonce_neg2,
            expected_stock_bootin_sha256=stock_sha,
            expected_shim_sha256=shim_sha,
            state_payload=state_disabled,
        )
    )
    req_neg2_ba[-1] ^= 0xFF
    req_neg2 = bytes(req_neg2_ba)

    extra_files: list[tuple[str, bytes, int]] = [
        ("sbin/m3_dlopen_harness.elf", harness_bytes, 0o755),
        ("extra/m3_guard_worker.so", worker_so_bytes, 0o755),
        ("extra/stock_bootin.elf", stock_bootin_bytes, 0o755),
        ("extra/bootin_shim.elf", shim_bytes, 0o755),
        ("extra/req_neg1.bin", req_neg1, 0o644),
        ("extra/req_neg2.bin", req_neg2, 0o644),
    ]

    init_sh = """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /setting
mount -t tmpfs tmpfs /usr

mkdir -p /usr/bin /tmp/jiritsu /setting
cp /extra/stock_bootin.elf /usr/bin/bootin.elf
chmod 555 /usr/bin/bootin.elf
mount -o remount,ro /usr

# Negative Case 1: Wrong expected_stock_bootin_sha256
cp /extra/m3_guard_worker.so /tmp/jiritsu/libJit.so
cp /extra/req_neg1.bin /tmp/jiritsu/a7c2_m3.req
cp /extra/bootin_shim.elf /tmp/jiritsu/a7c2_m3.shim
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf NEG1
echo "NEG1_HARNESS_RC=$?"
if cmp /usr/bin/bootin.elf /extra/stock_bootin.elf && [ ! -e /usr/bin/bootin.real.elf ]; then
    echo "NEG1_BOOTIN_UNTOUCHED=1"
fi

# Negative Case 2: Corrupt request CRC-32
cp /extra/m3_guard_worker.so /tmp/jiritsu/libJit.so
cp /extra/req_neg2.bin /tmp/jiritsu/a7c2_m3.req
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf NEG2
echo "NEG2_HARNESS_RC=$?"
if cmp /usr/bin/bootin.elf /extra/stock_bootin.elf && [ ! -e /usr/bin/bootin.real.elf ]; then
    echo "NEG2_BOOTIN_UNTOUCHED=1"
fi

poweroff -f
"""

    res = _boot_sony_kernel_with_libdl(init_sh, extra_files=extra_files, timeout_sec=45)
    assert not res.timed_out, f"QEMU timed out!\n{res.log[-3000:]}"
    assert res.saw_power_down, f"Missing power down!\n{res.log[-3000:]}"

    assert "NEG1_HARNESS_RC=0" in res.log
    assert "NEG1_BOOTIN_UNTOUCHED=1" in res.log
    r_neg1 = mc.parse_m3_result(_extract_res_bytes(res.log, "NEG1"), expected_nonce=nonce_neg1)
    assert r_neg1["status_rc"] == -84  # -EILSEQ
    assert r_neg1["step_failed"] == 12
    assert r_neg1["unlink_rc"] == 0
    assert r_neg1["usr_ro_verified"] is True
    assert r_neg1["bootin_real_present"] is False
    assert r_neg1["guard_state_present"] is False
    assert r_neg1["bootin_sha256"] == stock_sha

    assert "NEG2_HARNESS_RC=0" in res.log
    assert "NEG2_BOOTIN_UNTOUCHED=1" in res.log
    r_neg2 = mc.parse_m3_result(_extract_res_bytes(res.log, "NEG2"), expected_nonce=nonce_neg2)
    assert r_neg2["status_rc"] == -84  # -EILSEQ
    assert r_neg2["step_failed"] == 2
    assert r_neg2["unlink_rc"] == 0
    assert r_neg2["usr_ro_verified"] is True
    assert r_neg2["bootin_real_present"] is False
    assert r_neg2["bootin_sha256"] == stock_sha


def _compile_static_musl_bin(tmp_path: Path, name: str, c_source: str) -> bytes:
    source = tmp_path / f"{name}.c"
    source.write_text(c_source, encoding="utf-8")
    executable = tmp_path / name
    subprocess.run(
        [str(bm3.VENV_PY), "-m", "ziglang", "cc", "-target", "aarch64-linux-musl", "-static",
         "-Os", str(source), "-o", str(executable)],
        check=True, capture_output=True,
    )
    return executable.read_bytes()


def _build_loop_writer(tmp_path: Path) -> bytes:
    return _compile_static_musl_bin(tmp_path, "loop_writer", r"""
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc == 3) {
        int loop = open(argv[1], O_RDWR);
        int image = open(argv[2], O_RDWR);
        return loop < 0 || image < 0 || ioctl(loop, LOOP_SET_FD, image) < 0;
    }
    struct timespec pause_time = {0, 1000000};
    while (access("/tmp/release", F_OK) != 0) {
        int fd = open("/usr/hold", O_WRONLY);
        if (fd >= 0) {
            puts("M3_WRITER_OPEN");
            fflush(stdout);
            while (access("/tmp/release", F_OK) != 0) nanosleep(&pause_time, NULL);
            return close(fd) != 0;
        }
        if (errno != EROFS) return 1;
        nanosleep(&pause_time, NULL);
    }
    return 0;
}
""")


def _build_mock_bootin(tmp_path: Path) -> bytes:
    return _compile_static_musl_bin(tmp_path, "mock_bootin", r"""
#include <stdio.h>
#include <time.h>
#include <unistd.h>

int main(void) {
    puts("MOCK_BOOTIN_READY");
    fflush(stdout);
    struct timespec ts = {0, 50000000L};
    while (access("/tmp/stop_bootin", F_OK) != 0) {
        nanosleep(&ts, NULL);
    }
    return 0;
}
""")


def test_m3_install_preserves_recoverable_state_when_ro_remount_is_busy(built_m3, tmp_path: Path):
    manifest, shim, harness = built_m3
    stock = b"#!/bin/busybox sh\necho STOCK_BOOTIN\n"
    nonce = b"m3_busy_remount!"
    disabled = at.GuardState(mode=at.MODE_DISABLED, flags=0).to_bytes()
    request = mc.pack_m3_request(
        op=mc.M3_OP_INSTALL_GUARD, flags=0, nonce=nonce, state_payload=disabled,
        expected_stock_bootin_sha256=hashlib.sha256(stock).hexdigest(),
        expected_shim_sha256=hashlib.sha256(shim).hexdigest(),
    )
    res = _boot_sony_kernel_with_libdl(
        """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mknod /dev/loop0 b 7 0
mknod /dev/ram1 b 1 1
/bin/busybox gzip -dc /extra/usr.gz > /tmp/usr.img
/extra/loop_writer /dev/loop0 /tmp/usr.img
mount -t ext2 -o sync,noatime /dev/loop0 /usr
/sbin/mkdosfs /dev/ram1
mount -t vfat -o sync /dev/ram1 /setting
mkdir -p /usr/bin /tmp/jiritsu
cp /extra/stock /usr/bin/bootin.elf
chmod 555 /usr/bin/bootin.elf
touch /usr/hold
mount -t ext2 -o remount,ro,sync,noatime /dev/loop0 /usr
/extra/loop_writer &
sleep 1
cp /extra/request /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
cp /extra/shim /tmp/jiritsu/a7c2_m3.shim
/sbin/m3_dlopen_harness.elf BUSY
cmp /extra/stock /usr/bin/bootin.elf && echo M3_STOCK_REINSTATED
[ ! -e /setting/a7c2_guard ] && echo M3_GUARD_DIR_CLEANED
touch /tmp/release
wait
poweroff -f
""",
        extra_files=[
            ("extra/loop_writer", _build_loop_writer(tmp_path), 0o755),
            ("extra/usr.gz", gzip.compress((PART_DIR / "nflasha7").read_bytes(), compresslevel=1), 0o644),
            ("extra/worker", _worker_bytes(manifest), 0o755),
            ("extra/request", request, 0o644),
            ("extra/stock", stock, 0o755),
            ("extra/shim", shim, 0o755),
            ("extra/disabled", disabled, 0o644),
            ("sbin/m3_dlopen_harness.elf", harness, 0o755),
        ],
    )
    assert res.saw_power_down and not res.timed_out
    assert "M3_WRITER_OPEN" in res.log
    result = mc.parse_m3_result(_extract_res_bytes(res.log, "BUSY"), expected_nonce=nonce)
    assert (result["status_rc"], result["step_failed"], result["usr_ro_verified"]) == (-errno.EBUSY, 16, False)
    assert result["guard_state_present"] is False
    assert "M3_STOCK_REINSTATED" in res.log
    assert "M3_GUARD_DIR_CLEANED" in res.log


def test_m3_install_and_uninstall_succeed_while_pid505_executes_bootin(
    built_m3: tuple[dict, bytes, bytes],
    tmp_path: Path,
):
    manifest, shim_bytes, harness_bytes = built_m3
    worker_bytes = _worker_bytes(manifest)
    loop_helper = _build_loop_writer(tmp_path)
    mock_bootin = _build_mock_bootin(tmp_path)
    usr_gz = gzip.compress((PART_DIR / "nflasha7").read_bytes(), compresslevel=1)

    mock_bootin_sha = hashlib.sha256(mock_bootin).hexdigest()
    shim_sha = hashlib.sha256(shim_bytes).hexdigest()
    disabled_state = at.GuardState(mode=at.MODE_DISABLED, boot_pending=0, flags=0).to_bytes()

    nonce_inst = b"m3_p505_install_"
    req_inst = mc.pack_m3_request(
        op=mc.M3_OP_INSTALL_GUARD,
        flags=0,
        nonce=nonce_inst,
        expected_stock_bootin_sha256=mock_bootin_sha,
        expected_shim_sha256=shim_sha,
        state_payload=disabled_state,
    )
    nonce_uninst_same = b"m3_p505_uninst_1"
    req_uninst_same = mc.pack_m3_request(
        op=mc.M3_OP_UNINSTALL_GUARD,
        flags=0,
        nonce=nonce_uninst_same,
        expected_stock_bootin_sha256=mock_bootin_sha,
        expected_shim_sha256=shim_sha,
    )

    # Boot 1: Same-session M3_OP_INSTALL_GUARD + M3_OP_UNINSTALL_GUARD while PID505 keeps executing
    res_same = _boot_sony_kernel_with_libdl(
        """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mknod /dev/loop0 b 7 0
mknod /dev/ram1 b 1 1
mknod /dev/ram2 b 1 2
/bin/busybox gzip -dc /extra/usr.gz > /tmp/usr.img
/extra/loop_helper /dev/loop0 /tmp/usr.img
mount -t ext2 -o rw,sync,noatime,nodiratime,errors=continue /dev/loop0 /usr
/sbin/mkdosfs /dev/ram1
/sbin/mkdosfs /dev/ram2
mount -t vfat -o rw,sync,noatime,nodiratime,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,shortname=mixed,posix_attr,avoid_dlink,errors=remount-ro /dev/ram1 /setting
mkdir -p /usr/bin /tmp/jiritsu
mount -t vfat -o rw,sync,dirsync,noatime,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,shortname=mixed,avoid_dlink,errors=remount-ro /dev/ram2 /tmp/jiritsu
cp /extra/mock_bootin /usr/bin/bootin.elf
chmod 555 /usr/bin/bootin.elf
sync
mount -t ext2 -o remount,ro,sync,noatime,nodiratime,errors=continue /dev/loop0 /usr

rm -f /tmp/stop_bootin /tmp/bootin.out
/usr/bin/bootin.elf > /tmp/bootin.out 2>&1 &
PID505=$!
i=0
while ! grep -q MOCK_BOOTIN_READY /tmp/bootin.out 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 100 ] && break
    /bin/busybox usleep 50000 2>/dev/null || sleep 1
done
cat /tmp/bootin.out
kill -0 $PID505 && echo "PID505_ALIVE_BEFORE=1"

cp /extra/req_inst /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
cp /extra/shim /tmp/jiritsu/a7c2_m3.shim
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf P505_INST
echo "INST_HARNESS_RC=$?"
kill -0 $PID505 && echo "PID505_ALIVE_AFTER_INST=1"
echo "MOUNT_AFTER_INST=$(grep ' /usr ' /proc/mounts)"

cp /extra/req_uninst /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf P505_UNINST
echo "UNINST_HARNESS_RC=$?"
kill -0 $PID505 && echo "PID505_ALIVE_AFTER_UNINST=1"
echo "MOUNT_AFTER_UNINST=$(grep ' /usr ' /proc/mounts)"
cmp /usr/bin/bootin.elf /extra/mock_bootin && echo "SAME_BOOTIN_RESTORED=1"
[ ! -e /usr/bin/bootin.real.elf ] && echo "SAME_BOOTIN_REAL_REMOVED=1"

# Pre-seed an orphan non-hardlinked copy of bootin.real.elf while PID505 runs stock bootin.elf
mount -t ext2 -o remount,rw,sync,noatime,nodiratime,errors=continue /dev/loop0 /usr
cp /extra/mock_bootin /usr/bin/bootin.real.elf
chmod 555 /usr/bin/bootin.real.elf
sync
mount -t ext2 -o remount,ro,sync,noatime,nodiratime,errors=continue /dev/loop0 /usr

cp /extra/req_inst /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
cp /extra/shim /tmp/jiritsu/a7c2_m3.shim
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf P505_ORPHAN
echo "ORPHAN_INST_RC=$?"
kill -0 $PID505 && echo "PID505_ALIVE_AFTER_ORPHAN=1"

touch /tmp/stop_bootin
wait $PID505
echo "PID505_EXIT_RC=$?"
poweroff -f
""",
        extra_files=[
            ("extra/loop_helper", loop_helper, 0o755),
            ("extra/usr.gz", usr_gz, 0o644),
            ("extra/mock_bootin", mock_bootin, 0o755),
            ("extra/worker", worker_bytes, 0o755),
            ("extra/shim", shim_bytes, 0o755),
            ("extra/req_inst", req_inst, 0o644),
            ("extra/req_uninst", req_uninst_same, 0o644),
            ("sbin/m3_dlopen_harness.elf", harness_bytes, 0o755),
        ],
        timeout_sec=45,
    )
    assert res_same.saw_power_down and not res_same.timed_out, f"Boot 1 failed:\n{res_same.log[-3000:]}"
    assert "MOCK_BOOTIN_READY" in res_same.log
    assert "PID505_ALIVE_BEFORE=1" in res_same.log
    assert "INST_HARNESS_RC=0" in res_same.log
    assert "PID505_ALIVE_AFTER_INST=1" in res_same.log
    assert "UNINST_HARNESS_RC=0" in res_same.log
    assert "PID505_ALIVE_AFTER_UNINST=1" in res_same.log
    assert "SAME_BOOTIN_RESTORED=1" in res_same.log
    assert "SAME_BOOTIN_REAL_REMOVED=1" in res_same.log
    assert "ORPHAN_INST_RC=0" in res_same.log
    assert "PID505_ALIVE_AFTER_ORPHAN=1" in res_same.log
    assert "PID505_EXIT_RC=0" in res_same.log

    r_orphan = mc.parse_m3_result(_extract_res_bytes(res_same.log, "P505_ORPHAN"), expected_nonce=nonce_inst)
    assert r_orphan["status_rc"] == 0
    assert r_orphan["step_failed"] == 0
    assert r_orphan["usr_ro_verified"] is True
    assert r_orphan["bootin_real_present"] is True
    assert r_orphan["bootin_sha256"] == shim_sha
    assert r_orphan["bootin_real_sha256"] == mock_bootin_sha

    r_inst = mc.parse_m3_result(_extract_res_bytes(res_same.log, "P505_INST"), expected_nonce=nonce_inst)
    assert r_inst["op"] == mc.M3_OP_INSTALL_GUARD
    assert r_inst["status_rc"] == 0
    assert r_inst["step_failed"] == 0
    assert r_inst["unlink_rc"] == 0
    assert r_inst["usr_ro_verified"] is True
    assert r_inst["bootin_real_present"] is True
    assert r_inst["guard_state_present"] is True
    assert r_inst["bootin_sha256"] == shim_sha
    assert r_inst["bootin_real_sha256"] == mock_bootin_sha

    r_uninst_same = mc.parse_m3_result(_extract_res_bytes(res_same.log, "P505_UNINST"), expected_nonce=nonce_uninst_same)
    assert r_uninst_same["op"] == mc.M3_OP_UNINSTALL_GUARD
    assert r_uninst_same["status_rc"] == 0
    assert r_uninst_same["step_failed"] == 0
    assert r_uninst_same["unlink_rc"] == 0
    assert r_uninst_same["usr_ro_verified"] is True
    assert r_uninst_same["bootin_real_present"] is False
    assert r_uninst_same["guard_state_present"] is False
    assert r_uninst_same["bootin_sha256"] == mock_bootin_sha

    # Boot 2: Post-reboot M3_OP_UNINSTALL_GUARD where bootin_shim.elf exec'd /usr/bin/bootin.real.elf
    nonce_uninst_post = b"m3_p505_post_rb_"
    req_uninst_post = mc.pack_m3_request(
        op=mc.M3_OP_UNINSTALL_GUARD,
        flags=0,
        nonce=nonce_uninst_post,
        expected_stock_bootin_sha256=mock_bootin_sha,
        expected_shim_sha256=shim_sha,
    )
    res_post = _boot_sony_kernel_with_libdl(
        """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mknod /dev/loop0 b 7 0
mknod /dev/ram1 b 1 1
mknod /dev/ram2 b 1 2
/bin/busybox gzip -dc /extra/usr.gz > /tmp/usr.img
/extra/loop_helper /dev/loop0 /tmp/usr.img
mount -t ext2 -o rw,sync,noatime,nodiratime,errors=continue /dev/loop0 /usr
/sbin/mkdosfs /dev/ram1
/sbin/mkdosfs /dev/ram2
mount -t vfat -o rw,sync,noatime,nodiratime,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,shortname=mixed,posix_attr,avoid_dlink,errors=remount-ro /dev/ram1 /setting
mkdir -p /usr/bin /tmp/jiritsu /setting/a7c2_guard
mount -t vfat -o rw,sync,dirsync,noatime,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,shortname=mixed,avoid_dlink,errors=remount-ro /dev/ram2 /tmp/jiritsu
cp /extra/shim /usr/bin/bootin.elf
cp /extra/mock_bootin /usr/bin/bootin.real.elf
chmod 555 /usr/bin/bootin.elf /usr/bin/bootin.real.elf
cp /extra/disabled_state /setting/a7c2_guard/state
sync
mount -t ext2 -o remount,ro,sync,noatime,nodiratime,errors=continue /dev/loop0 /usr

rm -f /tmp/stop_bootin /tmp/bootin.out
/usr/bin/bootin.elf > /tmp/bootin.out 2>&1 &
PID505=$!
i=0
while ! grep -q MOCK_BOOTIN_READY /tmp/bootin.out 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 100 ] && break
    /bin/busybox usleep 50000 2>/dev/null || sleep 1
done
cat /tmp/bootin.out
kill -0 $PID505 && echo "POST_PID505_ALIVE_BEFORE=1"

cp /extra/req_uninst /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf P505_POST
echo "POST_UNINST_HARNESS_RC=$?"
kill -0 $PID505 && echo "POST_PID505_ALIVE_AFTER=1"
echo "POST_MOUNT=$(grep ' /usr ' /proc/mounts)"
cmp /usr/bin/bootin.elf /extra/mock_bootin && echo "POST_BOOTIN_RESTORED=1"
[ ! -e /usr/bin/bootin.real.elf ] && echo "POST_BOOTIN_REAL_REMOVED=1"

touch /tmp/stop_bootin
wait $PID505
echo "POST_PID505_EXIT_RC=$?"
poweroff -f
""",
        extra_files=[
            ("extra/loop_helper", loop_helper, 0o755),
            ("extra/usr.gz", usr_gz, 0o644),
            ("extra/mock_bootin", mock_bootin, 0o755),
            ("extra/worker", worker_bytes, 0o755),
            ("extra/shim", shim_bytes, 0o755),
            ("extra/disabled_state", disabled_state, 0o644),
            ("extra/req_uninst", req_uninst_post, 0o644),
            ("sbin/m3_dlopen_harness.elf", harness_bytes, 0o755),
        ],
        timeout_sec=45,
    )
    assert res_post.saw_power_down and not res_post.timed_out, f"Boot 2 failed:\n{res_post.log[-3000:]}"
    assert "MOCK_BOOTIN_READY" in res_post.log
    assert "POST_PID505_ALIVE_BEFORE=1" in res_post.log
    assert "POST_UNINST_HARNESS_RC=0" in res_post.log
    assert "POST_PID505_ALIVE_AFTER=1" in res_post.log
    assert "POST_BOOTIN_RESTORED=1" in res_post.log
    assert "POST_BOOTIN_REAL_REMOVED=1" in res_post.log
    assert "POST_PID505_EXIT_RC=0" in res_post.log

    r_uninst_post = mc.parse_m3_result(_extract_res_bytes(res_post.log, "P505_POST"), expected_nonce=nonce_uninst_post)
    assert r_uninst_post["op"] == mc.M3_OP_UNINSTALL_GUARD
    assert r_uninst_post["status_rc"] == 0
    assert r_uninst_post["step_failed"] == 0
    assert r_uninst_post["unlink_rc"] == 0
    assert r_uninst_post["usr_ro_verified"] is True
    assert r_uninst_post["bootin_real_present"] is False
    assert r_uninst_post["guard_state_present"] is False
    assert r_uninst_post["bootin_sha256"] == mock_bootin_sha


def test_m3_install_aborts_and_reverts_stock_bootin_when_wbi_drop_fails_sony_qemu(
    built_m3: tuple[dict, bytes, bytes],
):
    manifest, shim_bytes, harness_bytes = built_m3
    worker_bytes = _worker_bytes(manifest)
    stock = b"#!/bin/busybox sh\necho STOCK_WBI_FALLBACK\n"
    stock_sha = hashlib.sha256(stock).hexdigest()
    shim_sha = hashlib.sha256(shim_bytes).hexdigest()
    nonce = b"m3_wbi_fail_rev!"
    disabled_state = at.GuardState(mode=at.MODE_DISABLED, boot_pending=0).to_bytes()
    req = mc.pack_m3_request(
        op=mc.M3_OP_INSTALL_GUARD,
        flags=mc.M3_REQ_FLAG_WBI_DROP,
        nonce=nonce,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
        state_payload=disabled_state,
    )
    res = _boot_sony_kernel_with_libdl(
        """#!/bin/busybox sh
mount -t proc proc /proc
# Deliberately do NOT mount sysfs on /sys so /sys/power/image_drop returns -ENOENT
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /setting
mount -t tmpfs tmpfs /usr
mkdir -p /usr/bin /tmp/jiritsu /setting
cp /extra/stock /usr/bin/bootin.elf
chmod 555 /usr/bin/bootin.elf
mount -o remount,ro /usr

cp /extra/req /tmp/jiritsu/a7c2_m3.req
cp /extra/shim /tmp/jiritsu/a7c2_m3.shim
cp /extra/worker /tmp/jiritsu/libJit.so
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf WBIFAIL
echo "WBIFAIL_RC=$?"
cmp /usr/bin/bootin.elf /extra/stock && echo "WBI_FAIL_REVERTED_STOCK=1"
[ ! -e /usr/bin/bootin.real.elf ] && echo "WBI_FAIL_REAL_REMOVED=1"
[ ! -e /setting/a7c2_guard ] && echo "WBI_FAIL_GUARD_DIR_CLEANED=1"
poweroff -f
""",
        extra_files=[
            ("extra/worker", worker_bytes, 0o755),
            ("extra/stock", stock, 0o755),
            ("extra/shim", shim_bytes, 0o755),
            ("extra/req", req, 0o644),
            ("sbin/m3_dlopen_harness.elf", harness_bytes, 0o755),
        ],
        timeout_sec=35,
    )
    assert res.saw_power_down and not res.timed_out
    assert "WBIFAIL_RC=0" in res.log
    assert "WBI_FAIL_REVERTED_STOCK=1" in res.log
    assert "WBI_FAIL_REAL_REMOVED=1" in res.log
    assert "WBI_FAIL_GUARD_DIR_CLEANED=1" in res.log
    r = mc.parse_m3_result(_extract_res_bytes(res.log, "WBIFAIL"), expected_nonce=nonce)
    assert r["status_rc"] == -errno.ENOENT
    assert r["step_failed"] == 19
    assert r["wbi_dropped"] is False
    assert r["usr_ro_verified"] is True
    assert r["bootin_real_present"] is False
    assert r["guard_state_present"] is False
    assert r["bootin_sha256"] == stock_sha


def test_m3_uninstall_refuses_while_watchdog_armed_sony_qemu(
    built_m3: tuple[dict, bytes, bytes],
):
    manifest, shim_bytes, harness_bytes = built_m3
    worker_bytes = _worker_bytes(manifest)
    stock = b"#!/bin/busybox sh\necho STOCK_WATCHDOG\n"
    stock_sha = hashlib.sha256(stock).hexdigest()
    shim_sha = hashlib.sha256(shim_bytes).hexdigest()
    nonce = b"m3_wdog_busy_001"
    armed_state = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=1,
        last_event=at.EVENT_ARMED_FLASH,
    ).to_bytes()
    drill_armed_state = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=1,
        last_event=0,  # EVENT_NONE (arm-drill / pre-apply latch)
    ).to_bytes()
    active_flash_state = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=0,
        last_event=at.EVENT_ARMED_FLASH,
    ).to_bytes()
    queued_disabled_state = at.GuardState(mode=at.MODE_DISABLED, boot_pending=0,
                                          flags=at.FLAG_PENDING_FORWARD).to_bytes()
    req = mc.pack_m3_request(
        op=mc.M3_OP_UNINSTALL_GUARD,
        flags=0,
        nonce=nonce,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
    )
    res = _boot_sony_kernel_with_libdl(
        """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /setting
mount -t tmpfs tmpfs /usr
mkdir -p /usr/bin /tmp/jiritsu /setting/a7c2_guard
cp /extra/shim /usr/bin/bootin.elf
cp /extra/stock /usr/bin/bootin.real.elf
chmod 555 /usr/bin/bootin.elf /usr/bin/bootin.real.elf
mount -o remount,ro /usr

cp /extra/armed_state /setting/a7c2_guard/state
cp /extra/req /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf WDOG
echo "WDOG_RC=$?"

cp /extra/drill_armed_state /setting/a7c2_guard/state
cp /extra/req /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf WDOG_DRILL

cp /extra/active_flash_state /setting/a7c2_guard/state
cp /extra/req /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf WDOG_ACT

cp /extra/queued_disabled_state /setting/a7c2_guard/state
cp /extra/req /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf WDOG_QUEUED

for state in RECOVERY LEGACY; do
    cp "/extra/$state" /setting/a7c2_guard/state
    cp /extra/req /tmp/jiritsu/a7c2_m3.req
    cp /extra/worker /tmp/jiritsu/libJit.so
    /sbin/m3_dlopen_harness.elf "WDOG_$state"
    cmp "/extra/$state" /setting/a7c2_guard/state || poweroff -f
done

rm /setting/a7c2_guard/state
printf 'unfinished' > /setting/a7c2_guard/forward.ard1.tmp
cp /extra/req /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf WDOG_ORPHAN
[ -e /setting/a7c2_guard/forward.ard1.tmp ] || poweroff -f

printf 'BAD_STATE_' > /setting/a7c2_guard/state
cp /extra/req /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
chmod 755 /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf WDOG_BAD

cmp /usr/bin/bootin.elf /extra/shim && echo "WDOG_SHIM_UNTOUCHED=1"
cmp /usr/bin/bootin.real.elf /extra/stock && echo "WDOG_REAL_UNTOUCHED=1"
poweroff -f
""",
        extra_files=[
            ("extra/worker", worker_bytes, 0o755),
            ("extra/stock", stock, 0o755),
            ("extra/shim", shim_bytes, 0o755),
            ("extra/armed_state", armed_state, 0o644),
            ("extra/drill_armed_state", drill_armed_state, 0o644),
            ("extra/active_flash_state", active_flash_state, 0o644),
            ("extra/queued_disabled_state", queued_disabled_state, 0o644),
            ("extra/RECOVERY", at.GuardState(mode=at.MODE_RECOVERY_REQUIRED).to_bytes(), 0o644),
            ("extra/LEGACY", at.GuardState(mode=at.MODE_ROLLED_BACK,
                                          last_event=at.EVENT_ROLLBACK_FAILED).to_bytes(), 0o644),
            ("extra/req", req, 0o644),
            ("sbin/m3_dlopen_harness.elf", harness_bytes, 0o755),
        ],
        timeout_sec=35,
    )
    assert res.saw_power_down and not res.timed_out
    assert "WDOG_RC=0" in res.log
    assert "WDOG_SHIM_UNTOUCHED=1" in res.log
    assert "WDOG_REAL_UNTOUCHED=1" in res.log
    for tag in ("WDOG", "WDOG_DRILL", "WDOG_ACT", "WDOG_QUEUED", "WDOG_RECOVERY", "WDOG_LEGACY", "WDOG_ORPHAN"):
        r = mc.parse_m3_result(_extract_res_bytes(res.log, tag), expected_nonce=nonce)
        assert r["status_rc"] == -errno.EBUSY
        assert r["step_failed"] == 26
        assert r["usr_ro_verified"] is True
        assert r["bootin_real_present"] is True
    r_bad = mc.parse_m3_result(_extract_res_bytes(res.log, "WDOG_BAD"), expected_nonce=nonce)
    assert r_bad["status_rc"] == -84  # Linux -EILSEQ
    assert r_bad["step_failed"] == 26
    assert r_bad["usr_ro_verified"] is True
    assert r_bad["bootin_real_present"] is True


def test_m3_uninstall_cleans_sen_smode_and_arm_drill_gates_and_reverts_on_wbi_fail_sony_qemu(
    built_m3: tuple[dict, bytes, bytes],
    tmp_path: Path,
):
    manifest, shim_bytes, harness_bytes = built_m3
    worker_bytes = _worker_bytes(manifest)
    stock = b"#!/bin/busybox sh\necho STOCK_R4R5\n"
    stock_sha = hashlib.sha256(stock).hexdigest()
    shim_sha = hashlib.sha256(shim_bytes).hexdigest()

    drill_orig = hm.DRILL_ORIG_BYTES
    drill_mut = hm.DRILL_MUT_BYTES
    orig_path = tmp_path / "drill_orig.bin"
    mut_path = tmp_path / "drill_mut.bin"
    ard_path = tmp_path / "drill.ard1"
    orig_path.write_bytes(drill_orig)
    mut_path.write_bytes(drill_mut)
    at.pack_ard([at.ArdInputSpec(hm.DRILL_TARGET_CAMERA_PATH, orig_path, mut_path)], ard_path)
    ard_bytes = ard_path.read_bytes()
    ard_sha = hashlib.sha256(ard_bytes).hexdigest()
    drill_mut_sha = hashlib.sha256(drill_mut).hexdigest()

    real_rollback_marker = b"REAL_73_FILE_ROLLBACK_ARD1_MUST_NOT_BE_OVERWRITTEN"
    armed_flash_state = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP, last_event=at.EVENT_ARMED_FLASH
    ).to_bytes()
    active_flash_state = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=0, flags=at.FLAG_WBI_DROP, last_event=at.EVENT_ARMED_FLASH
    ).to_bytes()
    rolled_back_state = at.GuardState(
        mode=at.MODE_ROLLED_BACK, boot_pending=0, flags=at.FLAG_WBI_DROP, last_event=at.EVENT_ROLLED_BACK, boot_count=2
    ).to_bytes()
    default_disabled_state = at.GuardState(
        mode=at.MODE_DISABLED, boot_pending=0, max_rollback_retry=2, flags=at.FLAG_WBI_DROP, health_delay_sec=25
    ).to_bytes()
    drill_armed_payload = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP, health_delay_sec=25
    ).to_bytes()

    nonce_arm = b"m3_r5_arm_test01"
    req_arm = mc.pack_m3_request(
        op=mc.M3_OP_ARM_HARMLESS_DRILL,
        flags=mc.M3_REQ_FLAG_WBI_DROP,
        nonce=nonce_arm,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
        state_payload=drill_armed_payload,
        ard_size=len(ard_bytes),
        ard_sha256=ard_sha,
        drill_mut_size=len(drill_mut),
        drill_mut_sha256=drill_mut_sha,
    )
    nonce_uninst = b"m3_r4_uninst_sen"
    req_uninst = mc.pack_m3_request(
        op=mc.M3_OP_UNINSTALL_GUARD,
        flags=0,
        nonce=nonce_uninst,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
    )

    res = _boot_sony_kernel_with_libdl(
        """#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /setting
mount -t tmpfs tmpfs /usr
mkdir -p /usr/bin /tmp/jiritsu /setting/a7c2_guard/rollback
cp /extra/shim /usr/bin/bootin.elf
cp /extra/stock /usr/bin/bootin.real.elf
chmod 555 /usr/bin/bootin.elf /usr/bin/bootin.real.elf
mount -o remount,ro /usr

# R5(a): arm-drill refused when FLASH_DELTA (pending=1, pending=0, or corrupt) and preserves existing rollback.ard1!
cp /extra/real_rb /setting/a7c2_guard/rollback/rollback.ard1
cp /extra/armed_flash /setting/a7c2_guard/state
cp /extra/req_arm /tmp/jiritsu/a7c2_m3.req
cp /extra/ard /tmp/jiritsu/a7c2_m3.ard
cp /extra/drill_mut /tmp/jiritsu/a7c2_m3.drill
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf R5_BUSY_PEND
cmp -s /setting/a7c2_guard/rollback/rollback.ard1 /extra/real_rb && echo "R5_PEND_RB_PRESERVED=1"

cp /extra/active_flash /setting/a7c2_guard/state
cp /extra/req_arm /tmp/jiritsu/a7c2_m3.req
cp /extra/ard /tmp/jiritsu/a7c2_m3.ard
cp /extra/drill_mut /tmp/jiritsu/a7c2_m3.drill
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf R5_BUSY_ACT
cmp -s /setting/a7c2_guard/rollback/rollback.ard1 /extra/real_rb && echo "R5_ACT_RB_PRESERVED=1"

printf 'CORRUPT_STATE' > /setting/a7c2_guard/state
cp /extra/req_arm /tmp/jiritsu/a7c2_m3.req
cp /extra/ard /tmp/jiritsu/a7c2_m3.ard
cp /extra/drill_mut /tmp/jiritsu/a7c2_m3.drill
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf R5_BAD_CRC
cmp -s /setting/a7c2_guard/rollback/rollback.ard1 /extra/real_rb && echo "R5_CRC_RB_PRESERVED=1"

# R5(b): arm-drill Step 25 WBI drop failure restores pre-existing inactive state (ROLLED_BACK) & cleans drill files
rm -f /setting/a7c2_guard/rollback/rollback.ard1
cp /extra/rolled_back /setting/a7c2_guard/state
mkdir -p /sys/power
mount -t tmpfs tmpfs /sys/power
cp /extra/req_arm /tmp/jiritsu/a7c2_m3.req
cp /extra/ard /tmp/jiritsu/a7c2_m3.ard
cp /extra/drill_mut /tmp/jiritsu/a7c2_m3.drill
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf R5_WBI_PREV
cmp -s /setting/a7c2_guard/state /extra/rolled_back && echo "R5_WBI_PREV_STATE_RESTORED=1"
[ ! -e /setting/a7c2_guard/drill_target.bin ] && [ ! -e /setting/a7c2_guard/rollback/rollback.ard1 ] && echo "R5_WBI_PREV_CLEANED=1"

# R5(c): arm-drill Step 25 WBI drop failure from -ENOENT state synthesizes valid MODE_DISABLED state & cleans drill files
rm -f /setting/a7c2_guard/state
cp /extra/req_arm /tmp/jiritsu/a7c2_m3.req
cp /extra/ard /tmp/jiritsu/a7c2_m3.ard
cp /extra/drill_mut /tmp/jiritsu/a7c2_m3.drill
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf R5_WBI_DEF
cmp -s /setting/a7c2_guard/state /extra/default_disabled && echo "R5_WBI_DEF_STATE_RESTORED=1"
[ ! -e /setting/a7c2_guard/drill_target.bin ] && [ ! -e /setting/a7c2_guard/rollback/rollback.ard1 ] && echo "R5_WBI_DEF_CLEANED=1"
umount /sys/power

# R4: Direct uninstall during Layer 3 rescue session (sen_armed="1" + /setting/sen/smode="UU") cleans both!
mkdir -p /setting/sen /setting/a7c2_guard
printf 'UU' > /setting/sen/smode
printf '1' > /setting/a7c2_guard/sen_armed
cp /extra/rolled_back /setting/a7c2_guard/state
cp /extra/req_uninst /tmp/jiritsu/a7c2_m3.req
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/m3_dlopen_harness.elf R4_UNINST_SEN
[ ! -e /setting/sen/smode ] && [ ! -e /setting/sen ] && [ ! -e /setting/a7c2_guard/sen_armed ] && echo "R4_SEN_SMODE_CLEANED=1"
cmp -s /usr/bin/bootin.elf /extra/stock && [ ! -e /usr/bin/bootin.real.elf ] && echo "R4_STOCK_RESTORED=1"

poweroff -f
""",
        extra_files=[
            ("sbin/m3_dlopen_harness.elf", harness_bytes, 0o755),
            ("extra/worker", worker_bytes, 0o755),
            ("extra/shim", shim_bytes, 0o755),
            ("extra/stock", stock, 0o755),
            ("extra/real_rb", real_rollback_marker, 0o644),
            ("extra/armed_flash", armed_flash_state, 0o644),
            ("extra/active_flash", active_flash_state, 0o644),
            ("extra/rolled_back", rolled_back_state, 0o644),
            ("extra/default_disabled", default_disabled_state, 0o644),
            ("extra/ard", ard_bytes, 0o644),
            ("extra/drill_mut", drill_mut, 0o644),
            ("extra/req_arm", req_arm, 0o644),
            ("extra/req_uninst", req_uninst, 0o644),
        ],
        timeout_sec=45,
    )
    assert res.saw_power_down and not res.timed_out, res.log[-3000:]

    for tag in ("R5_BUSY_PEND", "R5_BUSY_ACT"):
        r = mc.parse_m3_result(_extract_res_bytes(res.log, tag), expected_nonce=nonce_arm)
        assert (r["status_rc"], r["step_failed"]) == (-errno.EBUSY, 20)
    r_crc = mc.parse_m3_result(_extract_res_bytes(res.log, "R5_BAD_CRC"), expected_nonce=nonce_arm)
    assert (r_crc["status_rc"], r_crc["step_failed"]) == (-84, 20)
    assert "R5_PEND_RB_PRESERVED=1" in res.log
    assert "R5_ACT_RB_PRESERVED=1" in res.log
    assert "R5_CRC_RB_PRESERVED=1" in res.log

    for tag in ("R5_WBI_PREV", "R5_WBI_DEF"):
        r_wbi = mc.parse_m3_result(_extract_res_bytes(res.log, tag), expected_nonce=nonce_arm)
        assert (r_wbi["status_rc"], r_wbi["step_failed"]) == (-errno.ENOENT, 25)
        assert r_wbi["guard_state_present"] is True
        assert r_wbi["drill_target_present"] is False
    assert "R5_WBI_PREV_STATE_RESTORED=1" in res.log and "R5_WBI_PREV_CLEANED=1" in res.log
    assert "R5_WBI_DEF_STATE_RESTORED=1" in res.log and "R5_WBI_DEF_CLEANED=1" in res.log

    r_r4 = mc.parse_m3_result(_extract_res_bytes(res.log, "R4_UNINST_SEN"), expected_nonce=nonce_uninst)
    assert (r_r4["status_rc"], r_r4["step_failed"]) == (0, 0)
    assert "R4_SEN_SMODE_CLEANED=1" in res.log and "R4_STOCK_RESTORED=1" in res.log
