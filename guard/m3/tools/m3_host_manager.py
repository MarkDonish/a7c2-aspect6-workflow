#!/usr/bin/env python3
"""Milestone 3 Host Deployment Manager, 2026-11-23 Live-Baseline Reverse-Delta Validator,
and Harmless Self-Rescue Drill Orchestrator for Sony A7C II (ILCE-7CM2 2.01).

Offline Safety Invariants:
- M3_LIVE_DEVICE_ENABLED is permanently hardcoded to False in offline Milestone 3.
- Any --live invocation immediately raises RuntimeError before importing or touching USB.
- Never modifies BODYDATA.DAT, extracted/targets/*, or backups/* in place.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import sys
import tempfile
import time
from typing import Any

# Hardcoded offline safety lock: MUST be checked before any USB/transport import.
M3_LIVE_DEVICE_ENABLED = False

TOOLS_DIR = Path(__file__).resolve().parent
M3_DIR = TOOLS_DIR.parent
GUARD_DIR = M3_DIR.parent
PHASE1_ROOT = GUARD_DIR.parent

for _p in (TOOLS_DIR, GUARD_DIR / "tools", GUARD_DIR / "gate1/tools", PHASE1_ROOT / "aspect6/config"):
    _ps = str(_p)
    if _ps not in sys.path:
        sys.path.insert(0, _ps)

from offline_paths import load_spec, validate_language_table
import ard_tool as at  # noqa: E402
import aspect_transaction as tx  # noqa: E402
from analyze_live_baseline import is_bank5_string_uxc_name, parse_uxc_string_table  # noqa: E402
import m3_codec as mc  # noqa: E402
from m3_codec import (  # noqa: E402
    M3_OP_ARM_HARMLESS_DRILL,
    M3_OP_INSTALL_GUARD,
    M3_OP_NAMES,
    M3_OP_STATUS_VERIFY,
    M3_OP_UNINSTALL_GUARD,
    M3_REQ_FLAG_WBI_DROP,
    M3_RES_FLAG_BOOTIN_REAL_PRESENT,
    M3_RES_FLAG_DRILL_TARGET_PRESENT,
    M3_RES_FLAG_GUARD_STATE_PRESENT,
    M3_RES_FLAG_JBUSY_ABSENT,
    M3_RES_FLAG_PRELOAD_ABSENT,
    M3_RES_FLAG_USR_RO_VERIFIED,
    M3_RES_FLAG_WBI_DROPPED,
    M3_TEMP_ALLOWLIST,
    pack_m3_request,
    parse_m3_result,
    render_m3_result_markdown,
    unpack_m3_request,
)

# Pinned verified constants from Gate 1 (2026-11-23 Real Camera Capture)
PINNED_SERIAL_SHA256 = os.environ.get("A7C2_PINNED_SERIAL_SHA256", "0" * 64)
STOCK_BOOTIN_SIZE = 23960
STOCK_BOOTIN_SHA256 = "dab3ce4b6c28a6c9ffd9f0b893dce1d08f3ee7302a09df87e518409e728be2f2"

BOOTIN_SHIM_PATH = GUARD_DIR / "build/bootin_shim.elf"
EXPECTED_BOOTIN_SHIM_SIZE = 14264
EXPECTED_BOOTIN_SHIM_SHA256 = "32cd1e8874405d2d93ceecd16c5603710bf20e64c98a215237dedf2497c19ec6"

M3_WORKER_SO_PATH = GUARD_DIR / "m3/build/m3_guard_worker.so"
GATE1_FULL_PRIMARY = PHASE1_ROOT / "backups/gate1_live_20261123_full_primary"
GATE1_FULL_MIRROR = PHASE1_ROOT / "backups/gate1_live_20261123_full_mirror"

LIVE_20261123_CORE_HASHES: dict[str, dict[str, Any]] = {
    "bootin.elf": {
        "bytes": 23960,
        "size": 23960,
        "sha256": "dab3ce4b6c28a6c9ffd9f0b893dce1d08f3ee7302a09df87e518409e728be2f2",
        "camera_path": "/usr/bin/bootin.elf",
    },
    "appFw.so": {
        "bytes": 99960744,
        "size": 99960744,
        "sha256": "eaad807602ba2e9a97675b1d28624a7dd6096a231b900597b1670614c49a1091",
        "camera_path": "/usr/lib/appFw.so",
    },
    "cpapp-b.bin": {
        "bytes": 18090880,
        "size": 18090880,
        "sha256": "3b2454be230f7b155a986651336c628de7d3172dddf6b7bbcd7da064d6f2600b",
        "camera_path": "/cp/cpapp-b.bin",
    },
    "image_00_32_IPSX.uxc": {
        "bytes": 9958180,
        "size": 9958180,
        "sha256": "0c71a16edd6066e1c65a853ab216c9f4e4f17a23d714fb2793cc07fcfb3fcba4",
        "camera_path": "/usr/share/app/image_00_32_IPSX.uxc",
    },
    "libmpr.so": {
        "bytes": 3528576,
        "size": 3528576,
        "sha256": "4fb6d886c1ac620399d09c9c2ffc074315968cf0ada764062913c4e0783fc7f9",
        "camera_path": "/usr/lib/libmpr.so",
    },
    "av-cam.bin": {
        "bytes": 13797088,
        "size": 13797088,
        "sha256": "90343f5f2edc0393ad8809d907cfe648dfd3a82ce0ef39cf06167929d8955096",
        "camera_path": "/system/av-cam.bin",
    },
}

VERIFIED_CLEAN_CP_CAVES: dict[str, dict[str, int]] = {
    "cave1_clean": {
        "file_start": 0x9C9A,
        "file_end": 0x20000,
        "va_start": 0x111C9A,
        "va_end": 0x128000,
        "bytes": 90982,
    },
    "cave2_clean": {
        "file_start": 0x1101DA7,
        "file_end": 0x1140B80,
        "va_start": 0x1209DA7,
        "va_end": 0x1248B80,
        "bytes": 257497,
    },
}

MAX_M3_STAGE_BUDGET_BYTES = 40960  # 40 KiB << 1 MiB hardware redline
MAX_M3_V2_STAGE_BUDGET_BYTES = 65536
HARDWARE_FLASH_WRITE_REDLINE_BYTES = 1024 * 1024

DRILL_TARGET_CAMERA_PATH = "/setting/a7c2_guard/drill_target.bin"
DRILL_ORIG_BYTES = b"A7C2_M3_HARMLESS_DRILL_ORIGINAL_20261123\n"
DRILL_MUT_BYTES = b"A7C2_M3_HARMLESS_DRILL_MUTATED_CORRUPT_STATE_PAYLOAD_20261123!!\n"

assert len(DRILL_ORIG_BYTES) == 41
assert len(DRILL_MUT_BYTES) == 64

M3_TEMP_CLEANUP_ORDER: tuple[str, ...] = (
    "a7c2_m3.req",
    "a7c2_m3.shim",
    "a7c2_m3.ard",
    "a7c2_m3.drill",
    "a7c2_m3.tmp",
    "a7c2_m3.res",
    "libJit.so",
)

EXPECTED_GATE1_SAFETY_CHECKS: tuple[str, ...] = (
    "self_unlinked",
    "euid_zero",
    "detached_child",
    "preload_absent",
    "jbusy_absent",
    "usr_mount_ro",
    "all_hashes_ok",
    "nonce_verified",
)

EXPECTED_GATE1_CLEANUP_FILES: tuple[str, ...] = (
    "a7c2_gate1.nonce",
    "a7c2_gate1.tmp",
    "a7c2_gate1.report",
    "libJit.so",
)

CUSTOM_LOOK_EXPECTED_SLOTS: dict[int, str] = {
    0x200AB2C: "GR4 CineG",
    0x200AB2D: "Classic Chrome",
    0x200AB2E: "M Smooth",
    0x200AB2F: "GR4 CineY",
    0x200AB30: "Polaroid",
    0x200AB31: "GR Negative Film",
}

SIMULATED_235_UXC_SLOTS: dict[int, str] = {
    0x200A3E6: "2.35:1",
    0x200A3E7: "2.35:1 Anamorphic",
    0x200A3E8: "2.35:1 Frame",
    0x200A3E9: "2.35:1 Crop",
    0x200A3EA: "2.35:1 Guide",
    0x200A3EB: "2.35:1 Cinema",
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def build_ard1(specs: list[at.ArdInputSpec], out_path: Path, flags: int = 0) -> dict[str, Any]:
    """Build an ARD1 reverse-delta bundle using ard_tool.pack_ard."""
    return at.pack_ard(specs, out_path, flags=flags)


def apply_ard1(ard_path: Path, root_dir: Path) -> list[dict[str, Any]]:
    """Apply an ARD1 reverse-delta bundle to root_dir using ard_tool.apply_ard_host."""
    return at.apply_ard_host(ard_path, root_dir)


def ensure_live_device_enabled(
    *,
    allow_universal_live_opt_in: bool = False,
    serial_pin: str | None = None,
) -> None:
    """Reject any live device invocation unless explicitly unlocked via v2 double opt-in."""
    if M3_LIVE_DEVICE_ENABLED is True:
        return
    if (
        allow_universal_live_opt_in is True
        and os.environ.get("A7C2_UNLOCK_UNIVERSAL_LIVE") == "1"
        and isinstance(serial_pin, str)
        and re.fullmatch(r"[0-9a-f]{64}", serial_pin) is not None
        and serial_pin != "0" * 64
        and os.environ.get("A7C2_PINNED_SERIAL_SHA256", "").lower() == serial_pin
    ):
        return
    raise RuntimeError(
        "M3_LIVE_DEVICE_ENABLED is False (locked offline); review M3 QEMU & live-baseline tests first"
    )


def verify_gate1_full_baseline(
    primary_dir: Path = GATE1_FULL_PRIMARY,
    mirror_dir: Path | None = GATE1_FULL_MIRROR,
) -> dict[str, Any]:
    """Verify the 2026-11-23 Gate 1 dual backup (80 files), hashes, safety gates, and clean caves."""
    primary_root = Path(primary_dir)
    manifest_path = primary_root / "gate1_manifest.json"
    if mirror_dir is None:
        raise ValueError("Two independent backup copies are required")
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise FileNotFoundError(f"Missing gate1_manifest.json: {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    ident = manifest.get("identity", {})
    if manifest.get("firmware_version_confirmed") != "2.01" or ident.get("version") != "32014_05.2025101101":
        raise ValueError("Unrecognized firmware version for this historical ILCE-7CM2 backup profile")
    serial_sha = ident.get("serial_sha256")
    if serial_sha != PINNED_SERIAL_SHA256:
        raise ValueError("Serial SHA-256 mismatch with the configured Gate 1 pin")
    if ident.get("model") != "ILCE-7CM2":
        raise ValueError(f"Unexpected camera model in manifest: {ident.get('model')!r}")

    pb = manifest.get("phase_b_probe", {})
    safety_checks = pb.get("parsed_report", {}).get("safety_checks", {})
    for key in EXPECTED_GATE1_SAFETY_CHECKS:
        if safety_checks.get(key) is not True:
            raise ValueError(f"Gate 1 safety check failed or missing: {key}={safety_checks.get(key)!r}")

    cleanup_status = pb.get("cleanup_status", {})
    allowed_cleanup_states = {"absent", "deleted_and_verified_absent"}
    for tname in EXPECTED_GATE1_CLEANUP_FILES:
        st = cleanup_status.get(tname)
        if st not in allowed_cleanup_states:
            raise ValueError(f"Gate 1 temp file not verified clean: {tname}={st!r}")

    # Collect all 80 expected files from manifest
    expected_files: dict[str, dict[str, Any]] = {}
    pa = manifest.get("phase_a_backups", {})
    allowed = {"backup.preset.bin", "backup.saved.bin", "unit-02a40001.bin", "unit-02a4000d.bin",
               "setting/Backup.bin", "setting/development.txt", "setting/mode/dmode", "cpapp-b.bin", "bootin.elf"}
    if set(pa.get("files", {})) != allowed:
        raise ValueError("Unexpected phase A file names in backup manifest")
    for rel_path, info in pa.get("files", {}).items():
        if info.get("present", True) is False:
            continue
        expected_files[rel_path] = {"bytes": int(info["bytes"]), "sha256": info["sha256"]}

    uxc_files = pa.get("uxc_files", {})
    validate_language_table(load_spec(), uxc_files)
    if len(uxc_files) != 68:
        raise ValueError(f"Expected 68 UXC entries in manifest, got {len(uxc_files)}")
    for uxc_name, info in uxc_files.items():
        if Path(uxc_name).name != uxc_name or not is_bank5_string_uxc_name(uxc_name):
            raise ValueError("Unexpected UXC filename in backup manifest")
        expected_files[f"uxc/{uxc_name}"] = {"bytes": int(info["bytes"]), "sha256": info["sha256"]}

    large_pulled = pb.get("large_binaries_pulled", {})
    if set(large_pulled) != {"/usr/lib/appFw.so", "/usr/lib/libmpr.so", "/system/av-cam.bin",
                             "/usr/share/app/image_00_32_IPSX.uxc"}:
        raise ValueError("Unexpected large binary paths in backup manifest")
    for cam_path, info in large_pulled.items():
        fname = PurePosixPath(cam_path).name
        expected_files[fname] = {"bytes": int(info["bytes"]), "sha256": info["sha256"]}

    if len(expected_files) != 80:
        raise ValueError(f"Expected 80 total backup files in manifest, got {len(expected_files)}")

    # Verify pinned core hashes match manifest
    for fname, pinned in LIVE_20261123_CORE_HASHES.items():
        if fname not in expected_files:
            raise ValueError(f"Core binary missing from manifest expected files: {fname}")
        m_entry = expected_files[fname]
        if m_entry["bytes"] != pinned["bytes"] or m_entry["sha256"] != pinned["sha256"]:
            raise ValueError(
                f"Manifest entry for {fname} ({m_entry}) does not match pinned LIVE_20261123_CORE_HASHES ({pinned})"
            )

    orig_root = primary_root / "original"
    if not orig_root.is_dir():
        raise FileNotFoundError(f"Missing primary original directory: {orig_root}")
    mirror_root = Path(mirror_dir)
    if orig_root.is_symlink() or mirror_root.is_symlink() or orig_root.resolve() == mirror_root.resolve():
        raise ValueError("Backups must use distinct directories without symlinks")
    if not mirror_root.is_dir():
        raise FileNotFoundError(f"Missing mirror directory: {mirror_root}")

    mismatches: list[str] = []
    verified_count = 0
    core_verified = 0
    uxc_verified = 0

    for rel_path, spec in sorted(expected_files.items()):
        p_file = orig_root / rel_path
        if not p_file.is_file():
            mismatches.append(f"missing_primary:{rel_path}")
            continue
        p_size = p_file.stat().st_size
        if p_size != spec["bytes"]:
            mismatches.append(f"size_mismatch_primary:{rel_path}:{p_size}!={spec['bytes']}")
            continue

        if mirror_root is not None:
            m_file = mirror_root / rel_path
            if not m_file.is_file():
                mismatches.append(f"missing_mirror:{rel_path}")
                continue
            if (m_file.samefile(p_file) or m_file.resolve() != mirror_root.resolve() / rel_path
                    or p_file.resolve() != orig_root.resolve() / rel_path):
                raise ValueError("Backup file alias, symlink, or shared inode")
            m_size = m_file.stat().st_size
            if m_size != spec["bytes"]:
                mismatches.append(f"size_mismatch_mirror:{rel_path}:{m_size}!={spec['bytes']}")
                continue

        # Check SHA-256 on core binaries + 68 UXCs (and all remaining files)
        p_sha = _sha256_file(p_file)
        if p_sha != spec["sha256"]:
            mismatches.append(f"sha256_mismatch_primary:{rel_path}:{p_sha}!={spec['sha256']}")
            continue

        if mirror_root is not None:
            m_sha = _sha256_file(mirror_root / rel_path)
            if m_sha != spec["sha256"]:
                mismatches.append(f"sha256_mismatch_mirror:{rel_path}:{m_sha}!={spec['sha256']}")
                continue

        verified_count += 1
        if rel_path in LIVE_20261123_CORE_HASHES:
            core_verified += 1
        if rel_path.startswith("uxc/"):
            uxc_verified += 1

    if mismatches:
        raise ValueError(f"Gate 1 baseline verification failed ({len(mismatches)} mismatches): {mismatches[:5]}")

    # Verify clean CP caves in live cpapp-b.bin are 100% zero bytes
    cp_bytes = (orig_root / "cpapp-b.bin").read_bytes()
    clean_caves_status: dict[str, dict[str, Any]] = {}
    for cave_key, cspec in VERIFIED_CLEAN_CP_CAVES.items():
        start = cspec["file_start"]
        end = cspec["file_end"]
        expected_len = cspec["bytes"]
        if end - start != expected_len:
            raise ValueError(f"Invalid cave spec length for {cave_key}")
        sub = cp_bytes[start:end]
        is_all_zero = len(sub) == expected_len and sub == (b"\x00" * expected_len)
        if not is_all_zero:
            raise ValueError(
                f"Live cpapp-b.bin clean cave {cave_key} (0x{start:x}..0x{end:x}) is not 100% zero bytes!"
            )
        clean_caves_status[cave_key] = {
            "file_start": start,
            "file_start_hex": hex(start),
            "file_end": end,
            "file_end_hex": hex(end),
            "va_start": cspec["va_start"],
            "va_start_hex": hex(cspec["va_start"]),
            "va_end": cspec["va_end"],
            "va_end_hex": hex(cspec["va_end"]),
            "bytes": expected_len,
            "all_zero": True,
        }

    return {
        "ok": True,
        "primary_dir": str(primary_root),
        "mirror_dir": str(mirror_root) if mirror_root is not None else None,
        "serial_sha256": serial_sha,
        "safety_checks_passed": len(EXPECTED_GATE1_SAFETY_CHECKS),
        "safety_checks_total": len(EXPECTED_GATE1_SAFETY_CHECKS),
        "cleanup_verified": True,
        "total_files_verified": verified_count,
        "core_binaries_verified": core_verified,
        "uxc_files_verified": uxc_verified,
        "mirror_verified": mirror_root is not None,
        "mismatch_count": len(mismatches),
        "clean_caves_verified": clean_caves_status,
    }


def build_harmless_drill_bundle(
    work_dir: Path | None = None,
    *,
    boot_pending: int = 1,
    health_delay_sec: int = 25,
) -> dict[str, Any]:
    """Build and self-test the Milestone 3 harmless self-rescue drill bundle (64 B -> 41 B)."""
    drill_orig_bytes = DRILL_ORIG_BYTES
    drill_mut_bytes = DRILL_MUT_BYTES
    drill_orig_sha = _sha256_bytes(drill_orig_bytes)
    drill_mut_sha = _sha256_bytes(drill_mut_bytes)

    def _build_in_dir(base_dir: Path) -> tuple[bytes, dict[str, Any], int, str]:
        orig_file = base_dir / "drill_orig.bin"
        mut_file = base_dir / "drill_mut.bin"
        ard_file = base_dir / "drill_rollback.ard1"
        orig_file.write_bytes(drill_orig_bytes)
        mut_file.write_bytes(drill_mut_bytes)

        spec = at.ArdInputSpec(
            target_path=DRILL_TARGET_CAMERA_PATH,
            orig_path=orig_file,
            mod_path=mut_file,
            entry_flags=0,
        )
        ard_info = build_ard1([spec], ard_file)
        ard_raw = ard_file.read_bytes()

        # Verify in simulated root that apply_ard1 shrinks 64 B -> 41 B and restores exact SHA-256
        sim_root = base_dir / "sim_root"
        sim_target = sim_root / DRILL_TARGET_CAMERA_PATH.lstrip("/")
        sim_target.parent.mkdir(parents=True, exist_ok=True)
        sim_target.write_bytes(drill_mut_bytes)

        res = apply_ard1(ard_file, sim_root)
        if len(res) != 1 or res[0].get("status") != "restored":
            raise RuntimeError(f"Harmless drill ARD1 self-test unexpected status: {res}")
        restored_bytes = sim_target.read_bytes()
        restored_sha = _sha256_bytes(restored_bytes)
        if restored_bytes != drill_orig_bytes or restored_sha != drill_orig_sha:
            raise AssertionError("Harmless drill ARD1 self-test failed byte/SHA-256 verification")
        return ard_raw, ard_info, len(restored_bytes), restored_sha

    if work_dir is not None:
        wdir = Path(work_dir)
        wdir.mkdir(parents=True, exist_ok=True)
        ard_bytes, ard_info, restored_sz, restored_sha = _build_in_dir(wdir)
    else:
        with tempfile.TemporaryDirectory(prefix="a7c2_m3_drill_") as tmp:
            ard_bytes, ard_info, restored_sz, restored_sha = _build_in_dir(Path(tmp))

    disabled_state = at.GuardState(
        mode=at.MODE_DISABLED,
        boot_pending=0,
        rollback_attempts=0,
        max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP,
        health_delay_sec=health_delay_sec,
    )
    drill_state = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=boot_pending,
        rollback_attempts=0,
        max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP,
        health_delay_sec=health_delay_sec,
    )
    disabled_state_bytes = disabled_state.to_bytes()
    drill_state_bytes = drill_state.to_bytes()

    return {
        "target_path": DRILL_TARGET_CAMERA_PATH,
        "drill_orig_bytes": drill_orig_bytes,
        "drill_orig_size": len(drill_orig_bytes),
        "drill_orig_sha256": drill_orig_sha,
        "drill_mut_bytes": drill_mut_bytes,
        "drill_mut_size": len(drill_mut_bytes),
        "drill_mut_sha256": drill_mut_sha,
        "ard_bytes": ard_bytes,
        "ard_size": len(ard_bytes),
        "ard_sha256": _sha256_bytes(ard_bytes),
        "ard_info": ard_info,
        "disabled_state_bytes": disabled_state_bytes,
        "disabled_state_sha256": _sha256_bytes(disabled_state_bytes),
        "drill_state_bytes": drill_state_bytes,
        "drill_state_sha256": _sha256_bytes(drill_state_bytes),
        "self_test_restored": True,
        "self_test_restored_size": restored_sz,
        "self_test_restored_sha256": restored_sha,
    }


def _inject_uxc_free_slots_in_memory(raw_uxc: bytes, slot_texts: dict[int, str]) -> bytes:
    """Populate verified free slots (0x200a3e6..0x200a3eb) in a Bank-5 UXC without touching custom looks."""
    parsed = parse_uxc_string_table(raw_uxc)
    id_base_runtime = parsed["id_base_runtime"]
    id_base_disk = parsed["id_base_disk"]
    data_base = parsed["data_base"]
    free_set = set(parsed["free_ids"])

    # Confirm all 6 custom look slots exist before modification
    for look_rid, expected_label in CUSTOM_LOOK_EXPECTED_SLOTS.items():
        if look_rid not in parsed["entries"]:
            raise ValueError(f"Custom look slot 0x{look_rid:x} ({expected_label}) missing in live UXC")

    buf = bytearray(raw_uxc)
    rem = len(buf) & 3
    if rem:
        buf.extend(b"\x00" * (4 - rem))

    for rid, text in sorted(slot_texts.items()):
        if rid not in free_set:
            raise ValueError(f"Target UXC slot 0x{rid:x} is not free in live UXC")
        idx = rid - id_base_runtime
        disk_id = id_base_disk + idx
        rec_off = len(buf)
        if (rec_off - data_base) % 4 != 0:
            raise ValueError("Misaligned UXC string record offset")
        ptr_val = (rec_off - data_base) // 4
        if ptr_val >= 0xFFFF:
            raise ValueError(f"UXC pointer overflow: {ptr_val}")
        struct.pack_into("<H", buf, 16 + 2 * idx, ptr_val)
        rec = struct.pack("<I", disk_id) + text.encode("utf-8") + b"\x00"
        pad = (4 - (len(rec) & 3)) & 3
        buf.extend(rec + (b"\x00" * pad))

    modified_bytes = bytes(buf)
    reparsed = parse_uxc_string_table(modified_bytes)
    for rid, text in slot_texts.items():
        if reparsed["entries"].get(rid, {}).get("text") != text:
            raise AssertionError(f"UXC injected slot 0x{rid:x} failed re-parse verification")
    for look_rid, expected_label in CUSTOM_LOOK_EXPECTED_SLOTS.items():
        if reparsed["entries"].get(look_rid, {}).get("text") != expected_label:
            raise AssertionError(f"Custom look 0x{look_rid:x} disturbed during UXC injection")
    return modified_bytes


def verify_live_20261123_reverse_delta_preservation(
    primary_dir: Path = GATE1_FULL_PRIMARY,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Prove 100% SHA-256 reverse-delta restoration back to the user's 2026-11-23 custom-look live state."""
    orig_dir = Path(primary_dir) / "original"
    if not orig_dir.is_dir():
        raise FileNotFoundError(f"Missing live baseline original directory: {orig_dir}")

    live_targets: list[tuple[str, Path, str]] = [
        (
            "/usr/lib/appFw.so",
            orig_dir / "appFw.so",
            LIVE_20261123_CORE_HASHES["appFw.so"]["sha256"],
        ),
        (
            "/cp/cpapp-b.bin",
            orig_dir / "cpapp-b.bin",
            LIVE_20261123_CORE_HASHES["cpapp-b.bin"]["sha256"],
        ),
        (
            "/usr/share/app/image_00_32_IPSX.uxc",
            orig_dir / "image_00_32_IPSX.uxc",
            LIVE_20261123_CORE_HASHES["image_00_32_IPSX.uxc"]["sha256"],
        ),
        (
            "/usr/share/app/string_english_horizontal.uxc",
            orig_dir / "uxc/string_english_horizontal.uxc",
            "2b583d3d45def3bcabb67dc93534aeeeda9b8f7398b1b401293fc32fa03ea3a4",
        ),
        (
            "/usr/share/app/string_simplifiedchinese_horizontal.uxc",
            orig_dir / "uxc/string_simplifiedchinese_horizontal.uxc",
            "22b70502a911e3266a2ee017aa41afee42bedbc39d3c9e74d618ea1e509e1088",
        ),
    ]

    def _run_test(base_dir: Path) -> dict[str, Any]:
        mod_dir = base_dir / "modified"
        cam_root = base_dir / "sim_camera_root"
        mod_dir.mkdir(parents=True, exist_ok=True)
        cam_root.mkdir(parents=True, exist_ok=True)

        ard_specs: list[at.ArdInputSpec] = []
        pre_hashes: dict[str, str] = {}

        for cam_path, src_path, expected_live_sha in live_targets:
            if not src_path.is_file():
                raise FileNotFoundError(f"Missing live baseline file: {src_path}")
            src_sha = _sha256_file(src_path)
            if src_sha != expected_live_sha:
                raise ValueError(
                    f"Source live baseline SHA-256 mismatch for {src_path.name}: {src_sha} != {expected_live_sha}"
                )
            pre_hashes[cam_path] = src_sha

            mod_file = mod_dir / src_path.name
            if src_path.name == "cpapp-b.bin":
                raw_cp = bytearray(src_path.read_bytes())
                # Verify clean sub-caves 0x9c9a..0x9d9a and 0x1101da7..0x1101ea7 are zero before patch
                if raw_cp[0x9C9A:0x9D9A] != b"\x00" * 0x100:
                    raise ValueError("0x9c9a..0x9d9a is not clean zero bytes in live cpapp-b.bin")
                if raw_cp[0x1101DA7:0x1101EA7] != b"\x00" * 0x100:
                    raise ValueError("0x1101da7..0x1101ea7 is not clean zero bytes in live cpapp-b.bin")
                # Apply simulated 2.35:1 modifications strictly inside verified clean sub-caves
                raw_cp[0x9C9A:0x9D9A] = b"\x70\x47\x00\xbf" * 64
                raw_cp[0x1101DA7:0x1101EA7] = b"\x23\x51\x02\x35" * 64
                mod_file.write_bytes(raw_cp)
            elif src_path.name in (
                "string_english_horizontal.uxc",
                "string_simplifiedchinese_horizontal.uxc",
            ):
                mod_uxc = _inject_uxc_free_slots_in_memory(
                    src_path.read_bytes(), SIMULATED_235_UXC_SLOTS
                )
                mod_file.write_bytes(mod_uxc)
            elif src_path.name == "image_00_32_IPSX.uxc":
                shutil.copyfile(src_path, mod_file)
                with mod_file.open("r+b") as f:
                    f.seek(0x4000)
                    f.write(b"\x35\x02\x10\x00" * 12)
                    f.seek(0, os.SEEK_END)
                    f.write(b"\x55" * 1024)
            elif src_path.name == "appFw.so":
                shutil.copyfile(src_path, mod_file)
                with mod_file.open("r+b") as f:
                    f.seek(0x20)
                    f.write(b"\x00\x99\x8a\x09\x00\x00\x00\x00")
                    f.seek(0x5983618)
                    f.write(b"\xeb\x00\x00\x14" * 16)
                    f.seek(0, os.SEEK_END)
                    f.write(b"\xaa" * 4096)
            else:
                raise ValueError(f"Unexpected target: {src_path.name}")

            sim_dst = cam_root / cam_path.lstrip("/")
            sim_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(mod_file, sim_dst)
            ard_specs.append(
                at.ArdInputSpec(
                    target_path=cam_path,
                    orig_path=src_path,
                    mod_path=mod_file,
                    entry_flags=at.ARD_ENTRY_REQUIRES_REBOOT,
                )
            )

        ard_path = base_dir / "rollback_live_20261123.ard1"
        pack_summary = build_ard1(ard_specs, ard_path)
        apply_results = apply_ard1(ard_path, cam_root)

        restored_files: dict[str, dict[str, Any]] = {}
        for cam_path, src_path, expected_live_sha in live_targets:
            sim_dst = cam_root / cam_path.lstrip("/")
            restored_sha = _sha256_file(sim_dst)
            restored_size = sim_dst.stat().st_size
            orig_size = src_path.stat().st_size
            if restored_sha != expected_live_sha or restored_size != orig_size:
                raise AssertionError(
                    f"Live 2026-11-23 reverse-delta restore mismatch on {cam_path}: "
                    f"got ({restored_size}, {restored_sha}), expected ({orig_size}, {expected_live_sha})"
                )
            restored_files[cam_path] = {
                "size": restored_size,
                "sha256": restored_sha,
                "matches_live_20261123": True,
            }

        # Re-parse restored UXCs to verify all 6 custom looks are 100% preserved and 0x200a3e6..0x200a3eb are free
        preserved_looks: dict[str, str] = {}
        for uxc_rel in (
            "usr/share/app/string_english_horizontal.uxc",
            "usr/share/app/string_simplifiedchinese_horizontal.uxc",
        ):
            parsed_restored = parse_uxc_string_table((cam_root / uxc_rel).read_bytes())
            for look_rid, expected_label in CUSTOM_LOOK_EXPECTED_SLOTS.items():
                actual_label = parsed_restored["entries"].get(look_rid, {}).get("text")
                if actual_label != expected_label:
                    raise AssertionError(
                        f"Custom look 0x{look_rid:x} mismatch after restore in {uxc_rel}: {actual_label!r}"
                    )
                preserved_looks[hex(look_rid)] = actual_label
            for free_rid in SIMULATED_235_UXC_SLOTS:
                if free_rid not in parsed_restored["free_ids"]:
                    raise AssertionError(f"Slot 0x{free_rid:x} not restored to free in {uxc_rel}")

        return {
            "ok": True,
            "ard_total_bytes": pack_summary["total_bytes"],
            "ard_payload_crc32": pack_summary["payload_crc32"],
            "ard_files": pack_summary["files"],
            "apply_results": apply_results,
            "restored_files": restored_files,
            "custom_looks_preserved": preserved_looks,
            "tested_free_uxc_slots": [hex(k) for k in sorted(SIMULATED_235_UXC_SLOTS)],
            "tested_clean_cp_subcaves": [
                "0x9c9a..0x9d9a",
                "0x1101da7..0x1101ea7",
            ],
        }

    if work_dir is not None:
        wdir = Path(work_dir)
        wdir.mkdir(parents=True, exist_ok=True)
        return _run_test(wdir)
    with tempfile.TemporaryDirectory(prefix="a7c2_m3_live_rd_") as tmp:
        return _run_test(Path(tmp))


def _session_stage_m3_file(
    session: Any,
    name: str,
    data: bytes,
    staged_tracker: dict[str, int],
    max_stage_budget_bytes: int = MAX_M3_STAGE_BUDGET_BYTES,
) -> None:
    """Enforce the ABI-specific budget and verify each staged M3 input."""
    if name not in M3_TEMP_ALLOWLIST:
        raise ValueError(f"Filename not in M3_TEMP_ALLOWLIST: {name!r}")
    payload = bytes(data)
    if not payload:
        raise ValueError(f"Refusing to stage empty M3 temp file: {name!r}")

    new_total = staged_tracker["total"] + len(payload)
    if new_total > max_stage_budget_bytes:
        raise RuntimeError(
            f"M3 staging budget exceeded: {new_total} B > {max_stage_budget_bytes} B"
        )

    if session.read_path("/etc/ld.so.preload", missing=True) is not None:
        raise RuntimeError("Refusing M3 stage: /etc/ld.so.preload exists on camera")
    if session.read_path("/tmp/jbusy", missing=True) is not None:
        raise RuntimeError("Refusing M3 stage: /tmp/jbusy exists on camera")

    cam_target = f"/tmp/jiritsu/{name}"
    if session.read_path(cam_target, missing=True) is not None:
        raise RuntimeError(f"Refusing M3 stage: target already exists: {cam_target}")

    staged_tracker["total"] = new_total
    staged_tracker[name] = len(payload)

    if max_stage_budget_bytes == MAX_M3_V2_STAGE_BUDGET_BYTES:
        session.stage_m3_temp(name, payload, max_stage_budget_bytes=max_stage_budget_bytes)
    elif hasattr(session, "stage_m3_temp"):
        session.stage_m3_temp(name, payload)
    elif hasattr(session, "_select_jiritsu") and hasattr(session, "_jiritsu"):
        if hasattr(session, "staged_bytes_total"):
            session.staged_bytes_total += len(payload)
        session._select_jiritsu(cam_target)
        session._jiritsu(16, b"\x00\xff\x00" + payload)
    else:
        raise TypeError("Unsupported session object for M3 staging")

    # For non-libJit.so files, verify immediate byte-exact readback
    if name != "libJit.so":
        readback = session.read_path(cam_target, missing=True)
        if readback is None or _sha256_bytes(readback) != _sha256_bytes(payload):
            raise RuntimeError(f"Readback SHA-256 verification failed for {cam_target}")


def _session_delete_m3_file(session: Any, name: str) -> None:
    if name not in M3_TEMP_ALLOWLIST:
        raise ValueError(f"Filename not in M3_TEMP_ALLOWLIST: {name!r}")
    cam_target = f"/tmp/jiritsu/{name}"
    if hasattr(session, "delete_m3_temp"):
        session.delete_m3_temp(name)
    elif hasattr(session, "_select_jiritsu") and hasattr(session, "_jiritsu"):
        session._select_jiritsu(cam_target)
        session._jiritsu(18, b"\x00\xff")
    else:
        raise TypeError("Unsupported session object for M3 deletion")


def cleanup_m3_temps(session: Any) -> dict[str, str]:
    """Delete any present M3_TEMP_ALLOWLIST files under /tmp/jiritsu/ and verify absence."""
    status: dict[str, str] = {}
    for name in M3_TEMP_CLEANUP_ORDER:
        cam_path = f"/tmp/jiritsu/{name}"
        existing = session.read_path(cam_path, missing=True)
        if existing is None:
            status[name] = "absent"
            continue
        _session_delete_m3_file(session, name)
        after = session.read_path(cam_path, missing=True)
        if after is not None:
            raise RuntimeError(f"Failed to clean up M3 temporary file: {cam_path}")
        status[name] = "deleted_and_verified_absent"
    return status


def _generate_nonce() -> bytes:
    return os.urandom(8).hex().encode("ascii")


def run_m3_session_op(
    session: Any,
    op: int,
    *,
    worker_so_path: Path = M3_WORKER_SO_PATH,
    bootin_shim_path: Path = BOOTIN_SHIM_PATH,
    worker_so_bytes: bytes | None = None,
    bootin_shim_bytes: bytes | None = None,
    tx_generation: str | None = None,
    expected_shim_sha256: str | None = None,
    nonce: bytes | str | None = None,
    flags: int = M3_REQ_FLAG_WBI_DROP,
    poll_timeout: float = 30.0,
    poll_interval: float = 0.25,
    raise_on_worker_error: bool = True,
) -> dict[str, Any]:
    """Execute one M3 operation over a session with readback verification, budget enforcement, and safe cleanup."""
    if op not in M3_OP_NAMES:
        raise ValueError(f"Unsupported M3 operation: {op}")
    if not math.isfinite(poll_interval) or poll_interval <= 0:
        raise ValueError("poll_interval must be finite and positive")
    if not math.isfinite(poll_timeout) or poll_timeout <= 0:
        raise ValueError(f"poll_timeout must be > 0, got {poll_timeout}")

    v2 = tx_generation is not None
    budget = MAX_M3_V2_STAGE_BUDGET_BYTES if v2 else MAX_M3_STAGE_BUDGET_BYTES
    if v2:
        if getattr(session, "_live_usb", False) and not (
            getattr(session, "_universal_live_unlocked", False) is True
            and os.environ.get("A7C2_UNLOCK_UNIVERSAL_LIVE") == "1"
        ):
            raise RuntimeError("Universal Gate 2 is offline only")
        if op == M3_OP_ARM_HARMLESS_DRILL:
            raise ValueError("v2 aspect_tx_shim does not use v1 64B drill")
        if len(tx_generation) != 64 or bytes.fromhex(tx_generation).hex() != tx_generation:
            raise ValueError("Invalid transaction generation")
    if worker_so_bytes is None:
        w_path = Path(worker_so_path)
        if not w_path.is_file():
            raise FileNotFoundError(f"Missing M3 guard worker shared object: {w_path}")
        worker_so_bytes = w_path.read_bytes()

    if bootin_shim_bytes is None:
        s_path = Path(bootin_shim_path)
        if not s_path.is_file():
            raise FileNotFoundError(f"Missing bootin_shim.elf: {s_path}")
        bootin_shim_bytes = s_path.read_bytes()

    shim_sha = _sha256_bytes(bootin_shim_bytes)
    if v2:
        if (not 0 < len(bootin_shim_bytes) <= 32768 or shim_sha != expected_shim_sha256
                or shim_sha == EXPECTED_BOOTIN_SHIM_SHA256):
            raise ValueError("aspect_tx_shim.elf digest/size mismatch")
    elif len(bootin_shim_bytes) != EXPECTED_BOOTIN_SHIM_SIZE or shim_sha != EXPECTED_BOOTIN_SHIM_SHA256:
        raise ValueError(
            f"bootin_shim.elf digest/size mismatch: ({len(bootin_shim_bytes)}, {shim_sha}) "
            f"!= ({EXPECTED_BOOTIN_SHIM_SIZE}, {EXPECTED_BOOTIN_SHIM_SHA256})"
        )

    nonce_bytes = (
        _generate_nonce()
        if nonce is None
        else (nonce.encode("ascii") if isinstance(nonce, str) else bytes(nonce))
    )
    if len(nonce_bytes) != 16:
        raise ValueError(f"M3 nonce must be 16 bytes, got {len(nonce_bytes)}")

    drill_bundle = None if v2 else build_harmless_drill_bundle()
    staged_tracker: dict[str, int] = {"total": 0}
    cleanup_status: dict[str, str] = {}

    # Refuse if /etc/ld.so.preload, /tmp/jbusy, or /tmp/jiritsu/libJit.so exists before starting
    if session.read_path("/etc/ld.so.preload", missing=True) is not None:
        raise RuntimeError("Pre-flight failed: /etc/ld.so.preload exists on camera")
    if session.read_path("/tmp/jbusy", missing=True) is not None:
        raise RuntimeError("Pre-flight failed: /tmp/jbusy exists on camera")
    if session.read_path("/tmp/jiritsu/libJit.so", missing=True) is not None:
        raise RuntimeError("Pre-flight failed: /tmp/jiritsu/libJit.so already exists on camera")

    raw_res: bytes | None = None
    parsed: dict[str, Any] | None = None
    out_dict: dict[str, Any] | None = None
    primary_err: BaseException | None = None
    try:
        if v2:
            state_payload = (tx.state_bytes(tx_generation, tx.ROLLED_BACK)
                             if op == M3_OP_INSTALL_GUARD else bytes(tx.STATE.size))
        else:
            state_payload = drill_bundle["disabled_state_bytes"]
        ard_size = 0
        ard_sha = b"\x00" * 32
        d_orig_size = 0
        d_orig_sha = b"\x00" * 32
        d_mut_size = 0
        d_mut_sha = b"\x00" * 32

        if op == M3_OP_INSTALL_GUARD:
            _session_stage_m3_file(session, "a7c2_m3.shim", bootin_shim_bytes, staged_tracker, budget)
        elif op == M3_OP_ARM_HARMLESS_DRILL:
            _session_stage_m3_file(
                session, "a7c2_m3.ard", drill_bundle["ard_bytes"], staged_tracker
            )
            _session_stage_m3_file(
                session, "a7c2_m3.drill", drill_bundle["drill_mut_bytes"], staged_tracker
            )
            state_payload = drill_bundle["drill_state_bytes"]
            ard_size = drill_bundle["ard_size"]
            ard_sha = drill_bundle["ard_sha256"]
            d_orig_size = drill_bundle["drill_orig_size"]
            d_orig_sha = drill_bundle["drill_orig_sha256"]
            d_mut_size = drill_bundle["drill_mut_size"]
            d_mut_sha = drill_bundle["drill_mut_sha256"]

        pack = mc.pack_m3_request_v2 if v2 else pack_m3_request
        req_bytes = pack(
            op=op,
            flags=flags,
            nonce=nonce_bytes,
            expected_stock_bootin_sha256=STOCK_BOOTIN_SHA256,
            expected_shim_sha256=shim_sha,
            state_payload=state_payload,
            ard_size=ard_size,
            ard_sha256=ard_sha,
            drill_orig_size=d_orig_size,
            drill_orig_sha256=d_orig_sha,
            drill_mut_size=d_mut_size,
            drill_mut_sha256=d_mut_sha,
        )

        # Pre-check total budget INCLUDING req_bytes and worker_so_bytes before staging req/libJit.so
        projected_total = staged_tracker["total"] + len(req_bytes) + len(worker_so_bytes)
        if projected_total > budget:
            raise RuntimeError(
                f"M3 op {M3_OP_NAMES[op]} projected staging budget exceeded: "
                f"{projected_total} B > {budget} B"
            )

        _session_stage_m3_file(session, "a7c2_m3.req", req_bytes, staged_tracker, budget)
        _session_stage_m3_file(session, "libJit.so", worker_so_bytes, staged_tracker, budget)

        # Verify immediate self-unlink of /tmp/jiritsu/libJit.so
        if session.read_path("/tmp/jiritsu/libJit.so", missing=True) is not None:
            raise RuntimeError("CRITICAL: /tmp/jiritsu/libJit.so did not self-unlink immediately!")

        # Poll for /tmp/jiritsu/a7c2_m3.res
        deadline = time.monotonic() + poll_timeout
        while True:
            raw_res = session.read_path("/tmp/jiritsu/a7c2_m3.res", missing=True)
            if raw_res is not None:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Timed out waiting for /tmp/jiritsu/a7c2_m3.res ({poll_timeout}s) during {M3_OP_NAMES[op]}"
                )
            time.sleep(poll_interval)

        try:
            parsed = parse_m3_result(raw_res, expected_nonce=nonce_bytes)
            if parsed["version"] != (mc.M3_ABI_VERSION_V2 if v2 else mc.M3_ABI_VERSION):
                raise RuntimeError("M3 result ABI mismatch")
            if parsed["op"] != op:
                raise RuntimeError(f"M3 result op mismatch: got {parsed['op']}, expected {op}")
        except BaseException as parse_exc:
            parse_exc.raw_result_bytes = raw_res  # type: ignore[attr-defined]
            raise

        out_dict = {
            "op": op,
            "op_name": M3_OP_NAMES[op],
            "staged_bytes_total": staged_tracker["total"],
            "staged_files": {k: v for k, v in staged_tracker.items() if k != "total"},
            "max_stage_budget_bytes": budget,
            "result": parsed,
            "raw_result_bytes": raw_res,
            "markdown_report": render_m3_result_markdown(parsed),
            "cleanup_status": {},
        }
    except BaseException as exc:
        primary_err = exc
        raise
    finally:
        if getattr(session, "healthy", True):
            try:
                cleanup_status = cleanup_m3_temps(session)
            except BaseException as cleanup_exc:
                cleanup_status = {"_cleanup_error": str(cleanup_exc)}
                if out_dict is not None:
                    out_dict["cleanup_status"] = cleanup_status
                    cleanup_exc.raw_result_bytes = out_dict["raw_result_bytes"]
                    cleanup_exc.operation_result = out_dict["result"]
                if primary_err is None:
                    raise
            else:
                if out_dict is not None:
                    out_dict["cleanup_status"] = cleanup_status
        else:
            cleanup_status = {"_skipped": "session_unhealthy"}
            if out_dict is not None:
                out_dict["cleanup_status"] = cleanup_status

    assert out_dict is not None and parsed is not None
    if raise_on_worker_error:
        if not parsed["self_unlinked"]:
            err = RuntimeError(f"M3 worker reported non-zero unlink_rc={parsed['unlink_rc']}")
            err.m3_output = out_dict  # type: ignore[attr-defined]
            raise err
        if parsed["status_rc"] != 0 or parsed["step_failed"] != 0:
            err = RuntimeError(
                f"M3 worker operation {M3_OP_NAMES[op]} failed: "
                f"status_rc={parsed['status_rc']}, step_failed={parsed['step_failed']}"
            )
            err.m3_output = out_dict  # type: ignore[attr-defined]
            raise err

    return out_dict


def run_plan_check(
    primary_dir: Path = GATE1_FULL_PRIMARY,
    mirror_dir: Path | None = GATE1_FULL_MIRROR,
    bootin_shim_path: Path = BOOTIN_SHIM_PATH,
    worker_so_path: Path = M3_WORKER_SO_PATH,
) -> dict[str, Any]:
    """Run 100% pure-offline Milestone 3 readiness, baseline, drill, and flash-budget verification."""
    baseline_report = verify_gate1_full_baseline(primary_dir=primary_dir, mirror_dir=mirror_dir)
    drill_bundle = build_harmless_drill_bundle()

    shim_exists = Path(bootin_shim_path).is_file()
    shim_size = Path(bootin_shim_path).stat().st_size if shim_exists else 0
    shim_sha = _sha256_file(Path(bootin_shim_path)) if shim_exists else None
    if not shim_exists or shim_size != EXPECTED_BOOTIN_SHIM_SIZE or shim_sha != EXPECTED_BOOTIN_SHIM_SHA256:
        raise ValueError(
            f"bootin_shim.elf verification failed: exists={shim_exists}, size={shim_size}, sha256={shim_sha}"
        )

    worker_exists = Path(worker_so_path).is_file()
    worker_size = Path(worker_so_path).stat().st_size if worker_exists else 16968
    worker_sha = _sha256_file(Path(worker_so_path)) if worker_exists else "pending_build"

    op_budgets = {
        "M3_OP_STATUS_VERIFY": mc.M3_REQ_SIZE + worker_size,
        "M3_OP_INSTALL_GUARD": shim_size + mc.M3_REQ_SIZE + worker_size,
        "M3_OP_ARM_HARMLESS_DRILL": (
            drill_bundle["ard_size"]
            + drill_bundle["drill_mut_size"]
            + mc.M3_REQ_SIZE
            + worker_size
        ),
        "M3_OP_UNINSTALL_GUARD": mc.M3_REQ_SIZE + worker_size,
    }
    max_op_name, max_op_bytes = max(op_budgets.items(), key=lambda kv: kv[1])
    if max_op_bytes > MAX_M3_STAGE_BUDGET_BYTES:
        raise ValueError(
            f"Projected max M3 op budget {max_op_bytes} B exceeds MAX_M3_STAGE_BUDGET_BYTES ({MAX_M3_STAGE_BUDGET_BYTES} B)"
        )

    persistent_flash_writes = {
        "/usr/bin/bootin.real.elf": STOCK_BOOTIN_SIZE,
        "/usr/bin/bootin.elf": shim_size,
        "/setting/a7c2_guard/state": 64,
        "/setting/a7c2_guard/rollback/rollback.ard1": drill_bundle["ard_size"],
        DRILL_TARGET_CAMERA_PATH: drill_bundle["drill_mut_size"],
    }
    total_persistent_bytes = sum(persistent_flash_writes.values())

    return {
        "m3_live_device_enabled": M3_LIVE_DEVICE_ENABLED,
        "usb_modules_loaded": any(
            m.startswith("usb") or m.startswith("pmca") for m in sys.modules
        ),
        "baseline": baseline_report,
        "bootin_shim": {
            "path": str(bootin_shim_path),
            "exists": shim_exists,
            "bytes": shim_size,
            "sha256": shim_sha,
        },
        "m3_guard_worker": {
            "path": str(worker_so_path),
            "exists": worker_exists,
            "bytes": worker_size,
            "sha256": worker_sha,
        },
        "harmless_drill": {
            "target_path": drill_bundle["target_path"],
            "orig_bytes": drill_bundle["drill_orig_size"],
            "orig_sha256": drill_bundle["drill_orig_sha256"],
            "mut_bytes": drill_bundle["drill_mut_size"],
            "mut_sha256": drill_bundle["drill_mut_sha256"],
            "ard_bytes": drill_bundle["ard_size"],
            "ard_sha256": drill_bundle["ard_sha256"],
            "self_test_restored": drill_bundle["self_test_restored"],
        },
        "flash_write_budget": {
            "max_m3_stage_budget_bytes": MAX_M3_STAGE_BUDGET_BYTES,
            "hardware_redline_bytes": HARDWARE_FLASH_WRITE_REDLINE_BYTES,
            "op_stage_budgets_bytes": op_budgets,
            "peak_op": max_op_name,
            "peak_stage_bytes": max_op_bytes,
            "peak_pct_of_m3_cap": round(100.0 * max_op_bytes / MAX_M3_STAGE_BUDGET_BYTES, 2),
            "peak_pct_of_1mib_redline": round(
                100.0 * max_op_bytes / HARDWARE_FLASH_WRITE_REDLINE_BYTES, 2
            ),
            "persistent_flash_writes_bytes": persistent_flash_writes,
            "total_persistent_flash_bytes": total_persistent_bytes,
            "persistent_pct_of_1mib_redline": round(
                100.0 * total_persistent_bytes / HARDWARE_FLASH_WRITE_REDLINE_BYTES, 2
            ),
        },
    }


def render_plan_check_markdown(report: dict[str, Any]) -> str:
    b = report["baseline"]
    s = report["bootin_shim"]
    w = report["m3_guard_worker"]
    d = report["harmless_drill"]
    fb = report["flash_write_budget"]
    c1 = b["clean_caves_verified"]["cave1_clean"]
    c2 = b["clean_caves_verified"]["cave2_clean"]

    lines = [
        "# Milestone 3 Host Deployment Manager — Pure Offline Readiness Report",
        "",
        "## 1. Offline Safety & Baseline Verification",
        f"- **`M3_LIVE_DEVICE_ENABLED`**: `{report['m3_live_device_enabled']}` (Hardcoded Offline Lock)",
        f"- **USB Modules Imported**: `{report['usb_modules_loaded']}` (`0` USB access)",
        f"- **Pinned Camera Serial SHA-256**: `{b['serial_sha256']}`",
        f"- **Gate 1 Safety Checks**: `{b['safety_checks_passed']}/{b['safety_checks_total']}` PASS",
        f"- **Dual Backup Verified**: `{b['total_files_verified']}/80` files (`{b['core_binaries_verified']}` core binaries + `{b['uxc_files_verified']}` Bank-5 UXCs, `mismatches={b['mismatch_count']}`)",
        f"- **Live `cpapp-b.bin` Clean Sub-Cave 1**: `{c1['file_start_hex']}..{c1['file_end_hex']}` (`{c1['bytes']}` B, `all_zero={c1['all_zero']}`)",
        f"- **Live `cpapp-b.bin` Clean Sub-Cave 2**: `{c2['file_start_hex']}..{c2['file_end_hex']}` (`{c2['bytes']}` B, `all_zero={c2['all_zero']}`)",
        "",
        "## 2. Native Binaries & Harmless Self-Rescue Drill Bundle",
        f"- **`bootin_shim.elf`**: `{s['bytes']}` B, `sha256={s['sha256']}`",
        f"- **`m3_guard_worker.so`**: `exists={w['exists']}`, `{w['bytes']}` B, `sha256={w['sha256']}`",
        f"- **Drill Target**: `{d['target_path']}`",
        f"- **Drill Original (`41 B`)**: `sha256={d['orig_sha256']}`",
        f"- **Drill Mutated (`64 B`)**: `sha256={d['mut_sha256']}`",
        f"- **Drill `ARD1` Bundle**: `{d['ard_bytes']}` B (`sha256={d['ard_sha256']}`), `64 B -> 41 B` shrink + restore self-test = `{d['self_test_restored']}`",
        "",
        "## 3. Flash Write & `/tmp/jiritsu` Staging Budget (`<< 1 MiB`)",
        "| Operation | Staged `/tmp/jiritsu` Bytes | % of 40 KiB M3 Cap | % of 1 MiB Redline |",
        "|---|---:|---:|---:|",
    ]
    for op_name, bcnt in fb["op_stage_budgets_bytes"].items():
        pct_cap = 100.0 * bcnt / fb["max_m3_stage_budget_bytes"]
        pct_red = 100.0 * bcnt / fb["hardware_redline_bytes"]
        lines.append(f"| `{op_name}` | `{bcnt}` B | `{pct_cap:.2f}%` | `{pct_red:.2f}%` |")
    lines.extend(
        [
            "",
            f"- **Peak Single-Session Staged Bytes**: `{fb['peak_stage_bytes']}` B (`{fb['peak_pct_of_m3_cap']}%` of `40,960 B` cap, `{fb['peak_pct_of_1mib_redline']}%` of `1 MiB` redline)",
            f"- **Persistent Flash Footprint (Install + Drill)**: `{fb['total_persistent_flash_bytes']}` B (`{fb['persistent_pct_of_1mib_redline']}%` of `1 MiB` redline)",
        ]
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Milestone 3 Host Deployment Manager & Offline Validator (A7C II 2.01)"
    )
    parser.add_argument(
        "--plan-check",
        action="store_true",
        default=True,
        help="Run pure-offline Gate 1 baseline, drill bundle, and flash budget checks (default)",
    )
    parser.add_argument(
        "--verify-live-reverse-delta",
        action="store_true",
        help="Run full 2026-11-23 live-baseline Reverse-Delta custom-look preservation test",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON summary in addition to Markdown report",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Attempt live USB operation (LOCKED OFFLINE: always raises RuntimeError)",
    )
    parser.add_argument(
        "--op",
        choices=("status", "install", "arm-drill", "uninstall"),
        default="status",
        help="Operation for live mode (locked offline)",
    )
    args = parser.parse_args(argv)

    if args.live:
        ensure_live_device_enabled()

    report = run_plan_check()
    print(render_plan_check_markdown(report), end="")
    if args.verify_live_reverse_delta:
        rd = verify_live_20261123_reverse_delta_preservation()
        print(
            f"\n[OK] 2026-11-23 Live-Baseline Reverse-Delta Preservation: "
            f"ARD1={rd['ard_total_bytes']} B, custom_looks_preserved={len(rd['custom_looks_preserved'])}/6\n"
        )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
