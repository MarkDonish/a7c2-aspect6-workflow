#!/usr/bin/env python3
"""Gate 1 read-only live probe, safety-gated dual backup, and baseline diff orchestrator."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import sys
import time
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
GATE1_DIR = TOOLS_DIR.parent
GUARD_DIR = GATE1_DIR.parent
PHASE1_ROOT = GUARD_DIR.parent
SCRIPTS_DIR = PHASE1_ROOT / "scripts"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from analyze_live_baseline import (  # noqa: E402
    NFLASHA15_PATH,
    analyze_live_baseline,
    is_bank5_string_uxc_name,
)
from gate1_macos_transport import (  # noqa: E402
    CAMERA_WRITE_ENABLED,
    GATE1_TEMP_ALLOWLIST,
    MAX_STAGE_BUDGET_BYTES,
    Gate1ReadOnlySession,
    parse_bk4_identity,
)
from parse_gate1_report import parse_gate1_report, render_gate1_markdown  # noqa: E402

DEFAULT_PROBE_SO = GATE1_DIR / "build/gate1_probe.so"
MAX_PROBE_SO_BYTES = 32768
TEMP_CLEANUP_ORDER = (
    "a7c2_gate1.nonce",
    "a7c2_gate1.tmp",
    "a7c2_gate1.report",
    "libJit.so",
)

OFFICIAL_201_FILES: dict[str, dict[str, Any]] = {
    "/cp/cpapp-b.bin": {
        "size": 18090880,
        "sha256": "f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428",
    },
    "/usr/lib/appFw.so": {
        "size": 99960744,
        "sha256": "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b",
    },
    "/system/av-cam.bin": {
        "size": 13797088,
        "sha256": "90343f5f2edc0393ad8809d907cfe648dfd3a82ce0ef39cf06167929d8955096",
    },
    "/usr/lib/libmpr.so": {
        "size": 3528576,
        "sha256": "4fb6d886c1ac620399d09c9c2ffc074315968cf0ada764062913c4e0783fc7f9",
    },
    "/usr/share/app/image_00_32_IPSX.uxc": {
        "size": 9949936,
        "sha256": "d5ec718d642fa8b813cf05c45bb0bc53f68b9bc4152fe003f01cdc39efc8a9db",
    },
    "/usr/bin/bootin.elf": {
        "size": 23960,
        "sha256": "dab3ce4b6c28a6c9ffd9f0b893dce1d08f3ee7302a09df87e518409e728be2f2",
    },
}

LARGE_BINARY_TARGETS: tuple[str, ...] = (
    "/usr/lib/appFw.so",
    "/usr/lib/libmpr.so",
    "/system/av-cam.bin",
    "/usr/share/app/image_00_32_IPSX.uxc",
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def discover_bank5_uxc_paths(
    nflasha15_path: Path = NFLASHA15_PATH, mount_prefix: str = "/usr"
) -> list[str]:
    """Read /share/app/string_*.uxc from nflasha15 via Ext2Reader and filter to 68 bank-5 paths."""
    scripts_str = str(SCRIPTS_DIR)
    if scripts_str not in sys.path:
        sys.path.insert(0, scripts_str)
    from extract_targets import Ext2Reader

    with Ext2Reader(nflasha15_path) as ext15:
        walk = ext15.walk()
        uxc_paths = sorted(
            p
            for p, info in walk.items()
            if info.get("type") == "file"
            and p.startswith("/share/app/")
            and is_bank5_string_uxc_name(PurePosixPath(p).name)
        )
    if len(uxc_paths) != 68:
        raise RuntimeError(f"Expected 68 bank-5 UXC paths in nflasha15, found {len(uxc_paths)}")
    prefix = mount_prefix.rstrip("/")
    return [f"{prefix}{p}" if prefix else p for p in uxc_paths]


def _check_empty_or_new_dir(path: Path, label: str) -> Path:
    resolved = path.resolve()
    if resolved.exists():
        if not resolved.is_dir():
            raise ValueError(f"{label} 不是目录: {resolved}")
        if any(resolved.iterdir()):
            raise ValueError(f"{label} 必须不存在或为空目录，以保留历史记录: {resolved}")
    return resolved


def validate_live_guardrails(
    *,
    confirm_battery_over_50: bool,
    confirm_firmware: str | None,
    output_dir: Path | None,
    second_backup_dir: Path | None = None,
    skip_jit_probe: bool = False,
    probe_so_path: Path = DEFAULT_PROBE_SO,
) -> tuple[Path, Path | None]:
    """Validate all safety guardrails strictly BEFORE importing or opening USB."""
    if CAMERA_WRITE_ENABLED is not False:
        raise RuntimeError("CAMERA_WRITE_ENABLED must be False")
    if not confirm_battery_over_50:
        raise ValueError("必须明确传入 --confirm-battery-over-50 确认使用原厂电池且电量 > 50%")
    if confirm_firmware != "2.01":
        raise ValueError("必须明确传入 --confirm-firmware 2.01（仅支持 A7C II 2.01）")
    if output_dir is None:
        raise ValueError("--live 模式必须指定 --output-dir")

    primary = _check_empty_or_new_dir(output_dir, "--output-dir")
    second: Path | None = None
    if second_backup_dir is not None:
        second = _check_empty_or_new_dir(second_backup_dir, "--second-backup-dir")
        if second == primary or primary in second.parents or second in primary.parents:
            raise ValueError("--second-backup-dir 必须与 --output-dir 完全独立，不可重叠或互相包含")

    if not skip_jit_probe:
        probe_path = Path(probe_so_path)
        if not probe_path.is_file():
            raise FileNotFoundError(f"找不到 Gate 1 探针共享库: {probe_path}")
        size = probe_path.stat().st_size
        if size <= 0 or size > MAX_PROBE_SO_BYTES:
            raise ValueError(
                f"gate1_probe.so 大小异常 ({size} B)，要求 1..{MAX_PROBE_SO_BYTES} B"
            )
    return primary, second


def _write_verified(dst: Path, data: bytes) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    if dst.read_bytes() != data:
        raise RuntimeError(f"本地备份写入读回校验失败: {dst}")


def _write_dual_verified(
    rel_path: str,
    data: bytes,
    primary_root: Path,
    second_root: Path | None,
) -> dict[str, Any]:
    p_dst = primary_root / rel_path
    _write_verified(p_dst, data)
    if second_root is not None:
        s_dst = second_root / rel_path
        _write_verified(s_dst, data)
    return {"bytes": len(data), "sha256": _sha256_hex(data)}


def cleanup_gate1_temps(session: Any) -> dict[str, str]:
    """Delete any leftover Gate 1 temp files from /tmp/jiritsu and verify absent."""
    status: dict[str, str] = {}
    for name in TEMP_CLEANUP_ORDER:
        cam_path = f"/tmp/jiritsu/{name}"
        existing = session.read_path(cam_path, missing=True)
        if existing is None:
            status[name] = "absent"
            continue
        session.delete_gate1_temp(name)
        after = session.read_path(cam_path, missing=True)
        if after is not None:
            raise RuntimeError(f"清理后 {cam_path} 仍然存在")
        status[name] = "deleted_and_verified_absent"
    return status


def _render_phase_a_c_summary_md(manifest: dict[str, Any]) -> str:
    ident = manifest["identity"]
    pa = manifest["phase_a_backups"]
    pb = manifest["phase_b_probe"]
    pc = manifest["phase_c_baseline_diff"]["summary"]
    caves = manifest["phase_c_baseline_diff"]["cpapp"]["caves"]
    lines = [
        "",
        "## Phase A Senser Read-Only Backup Summary",
        f"- **Model**: `{ident['model']}` (`version={ident.get('version', '')}`, `region={ident.get('region', '')}`)",
        f"- **Serial SHA-256**: `{ident['serial_sha256']}`",
        f"- **Dual Backup Verified**: `{manifest['second_backup_dir'] is not None}`",
        f"- **68 Bank-5 UXC Count**: `{pa['uxc_count']}`",
        f"- **cpapp-b.bin SHA-256**: `{pa['files']['cpapp-b.bin']['sha256']}` ({pa['files']['cpapp-b.bin']['bytes']} B)",
        f"- **bootin.elf SHA-256**: `{pa['files']['bootin.elf']['sha256']}` ({pa['files']['bootin.elf']['bytes']} B)",
    ]
    if pb.get("large_binaries_pulled"):
        lines.append(f"- **Large Binaries Pulled (`{len(pb['large_binaries_pulled'])}`)**:")
        for cam_path, info in pb["large_binaries_pulled"].items():
            lines.append(
                f"  - `{cam_path}`: `{info['bytes']}` B, `sha256={info['sha256']}`, "
                f"`matches_official_201={info.get('matches_official_201')}`"
            )
    lines.extend(
        [
            "",
            "## Phase C Baseline Diff vs Official 2.01",
            f"- **cpapp-b.bin matches official**: `{pc['cpapp_matches_official']}` (`diff_ranges={pc['cpapp_diff_range_count']}`, `diff_bytes={pc['cpapp_total_diff_bytes']}`)",
            f"- **Cave 1 (`0xd91..0x20000`)**: `untouched={pc['cave1_untouched']}`, `largest_clean={pc['cave1_largest_clean_bytes']}` B",
            f"- **Cave 2 (`0x1100b7f..0x1140b80`)**: `untouched={pc['cave2_untouched']}`, `largest_clean={pc['cave2_largest_clean_bytes']}` B",
            f"- **UXC Bank 5**: `common_free={pc['uxc_common_free_count']}`, `runs>=6={pc['uxc_contiguous_runs_ge_min']}`, `modified_files={pc['uxc_modified_file_count']}`, `modified_slots={pc['uxc_modified_slot_count']}`",
        ]
    )
    for cname in ("cave1", "cave2"):
        if caves[cname]["overlapping_ranges"]:
            lines.append(f"- **{cname} overlaps**: `{caves[cname]['overlapping_ranges']}`")
    return "\n".join(lines) + "\n"


def _rescue_prior_report_temps(session: Any, out_root: Path) -> tuple[int | None, int | None]:
    """Rescue any leftover report from a prior timed-out run and remove stale tmp/report.

    Never deletes libJit.so or a7c2_gate1.nonce here; those continue to trigger strict refusal.
    """
    rescued_report_bytes: int | None = None
    rescued_tmp_bytes: int | None = None

    prior_report = session.read_path("/tmp/jiritsu/a7c2_gate1.report", missing=True)
    if prior_report is not None:
        _write_verified(out_root / "rescued_prior_report.bin", prior_report)
        rescued_report_bytes = len(prior_report)
        print(
            f"[Phase B] 发现上次遗留 /tmp/jiritsu/a7c2_gate1.report ({rescued_report_bytes} B)，已归档至 rescued_prior_report.bin 并清理。",
            flush=True,
        )
        session.delete_gate1_temp("a7c2_gate1.report")
        if session.read_path("/tmp/jiritsu/a7c2_gate1.report", missing=True) is not None:
            raise RuntimeError("清理遗留 /tmp/jiritsu/a7c2_gate1.report 失败")

    prior_tmp = session.read_path("/tmp/jiritsu/a7c2_gate1.tmp", missing=True)
    if prior_tmp is not None:
        rescued_tmp_bytes = len(prior_tmp)
        print(
            f"[Phase B] 清理上次遗留 /tmp/jiritsu/a7c2_gate1.tmp ({rescued_tmp_bytes} B)。",
            flush=True,
        )
        session.delete_gate1_temp("a7c2_gate1.tmp")
        if session.read_path("/tmp/jiritsu/a7c2_gate1.tmp", missing=True) is not None:
            raise RuntimeError("清理遗留 /tmp/jiritsu/a7c2_gate1.tmp 失败")

    return rescued_report_bytes, rescued_tmp_bytes


def _positive_finite(value: float, label: str) -> None:
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{label} 必须为有限正数，当前为 {value}")


def run_gate1_session(
    session: Any,
    output_dir: Path,
    *,
    second_backup_dir: Path | None = None,
    skip_jit_probe: bool = False,
    include_large_binaries: bool = False,
    probe_so_path: Path = DEFAULT_PROBE_SO,
    nflasha15_path: Path = NFLASHA15_PATH,
    official_cp_path: Path | None = None,
    poll_timeout: float = 45.0,
    poll_interval: float = 0.25,
) -> dict[str, Any]:
    """Execute Phase A (backup) -> Phase B (native probe) -> Phase C (diff analysis)."""
    _positive_finite(poll_timeout, "poll_timeout")
    _positive_finite(poll_interval, "poll_interval")
    out_root = _check_empty_or_new_dir(Path(output_dir), "output_dir")
    sec_root = (
        _check_empty_or_new_dir(Path(second_backup_dir), "second_backup_dir")
        if second_backup_dir is not None
        else None
    )
    if sec_root is not None and (
        sec_root == out_root or out_root in sec_root.parents or sec_root in out_root.parents
    ):
        raise ValueError("second_backup_dir must be disjoint from output_dir")

    orig_dir = out_root / "original"
    orig_dir.mkdir(parents=True, exist_ok=True)
    if sec_root is not None:
        sec_root.mkdir(parents=True, exist_ok=True)

    # --- Phase A: Senser read-only backup ---
    print("[Phase A] 读取 BK4 机内基线与身份摘要...", flush=True)
    backup_preset = session.get_backup_preset(preset=True)
    backup_saved = session.get_backup_preset(preset=False)
    identity = parse_bk4_identity(backup_preset)
    print(
        f"[Phase A] 已核验机身 {identity['model']} (serial_sha256={identity['serial_sha256'][:16]}..., version={identity.get('version', '')})",
        flush=True,
    )

    phase_a_files: dict[str, Any] = {}
    phase_a_files["backup.preset.bin"] = _write_dual_verified(
        "backup.preset.bin", backup_preset, orig_dir, sec_root
    )
    phase_a_files["backup.saved.bin"] = _write_dual_verified(
        "backup.saved.bin", backup_saved, orig_dir, sec_root
    )

    for key in (0x02A40001, 0x02A4000D):
        unit_data = session.cp_read(key)
        rel = f"unit-{key:08x}.bin"
        phase_a_files[rel] = _write_dual_verified(rel, unit_data, orig_dir, sec_root)

    setting_targets = [
        ("/setting/Backup.bin", "setting/Backup.bin", False),
        ("/setting/development.txt", "setting/development.txt", True),
        ("/setting/mode/dmode", "setting/mode/dmode", True),
    ]
    for cam_path, rel_path, tol_missing in setting_targets:
        data = session.read_path(cam_path, missing=tol_missing)
        if data is None:
            phase_a_files[rel_path] = {"present": False, "bytes": 0, "sha256": None}
        else:
            info = _write_dual_verified(rel_path, data, orig_dir, sec_root)
            info["present"] = True
            phase_a_files[rel_path] = info

    print("[Phase A] 拉取活体 /cp/cpapp-b.bin 与 /usr/bin/bootin.elf...", flush=True)
    cp_bytes = session.read_path("/cp/cpapp-b.bin", missing=False)
    phase_a_files["cpapp-b.bin"] = _write_dual_verified(
        "cpapp-b.bin", cp_bytes, orig_dir, sec_root
    )

    bootin_bytes = session.read_path("/usr/bin/bootin.elf", missing=False)
    phase_a_files["bootin.elf"] = _write_dual_verified(
        "bootin.elf", bootin_bytes, orig_dir, sec_root
    )

    print("[Phase A] 拉取全部 68 个活体 string_*.uxc...", flush=True)
    uxc_cam_paths = discover_bank5_uxc_paths(nflasha15_path=nflasha15_path)
    uxc_hashes: dict[str, dict[str, Any]] = {}
    for cam_path in uxc_cam_paths:
        fname = PurePosixPath(cam_path).name
        blob = session.read_path(cam_path, missing=False)
        uxc_hashes[fname] = _write_dual_verified(
            f"uxc/{fname}", blob, orig_dir, sec_root
        )
    print("[Phase A] 76 份核心基线文件双份写入与校验完成。", flush=True)

    pulled_large: dict[str, dict[str, Any]] = {}
    if include_large_binaries:
        for cam_path in LARGE_BINARY_TARGETS:
            print(f"[Phase A] 拉取完整大二进制 {cam_path}...", flush=True)
            blob = session.read_path(cam_path, missing=False)
            off = OFFICIAL_201_FILES[cam_path]
            bname = PurePosixPath(cam_path).name
            info = _write_dual_verified(bname, blob, orig_dir, sec_root)
            matches_off = len(blob) == off["size"] and info["sha256"] == off["sha256"]
            info["matches_official_201"] = matches_off
            info["pulled_in_phase"] = "A"
            pulled_large[cam_path] = info
            print(
                f"[Phase A] 已双份保存 {bname} ({info['bytes']} B, matches_official_201={matches_off})",
                flush=True,
            )

    # --- Phase B: Read-only native probe ---
    parsed_report: dict[str, Any] | None = None
    cleanup_status: dict[str, str] = {}
    probe_so_sha256: str | None = None
    probe_so_bytes_len = 0
    rescued_prior_report_bytes: int | None = None
    rescued_prior_tmp_bytes: int | None = None

    if not skip_jit_probe:
        probe_path = Path(probe_so_path)
        if not probe_path.is_file():
            raise FileNotFoundError(f"找不到 Gate 1 探针共享库: {probe_path}")
        probe_bytes = probe_path.read_bytes()
        probe_so_bytes_len = len(probe_bytes)
        if probe_so_bytes_len <= 0 or probe_so_bytes_len > MAX_PROBE_SO_BYTES:
            raise ValueError(
                f"gate1_probe.so 大小异常 ({probe_so_bytes_len} B)，要求 1..{MAX_PROBE_SO_BYTES} B"
            )
        probe_so_sha256 = _sha256_hex(probe_bytes)

        nonce = os.urandom(8).hex().encode("ascii")
        if len(nonce) != 16:
            raise AssertionError("Nonce must be 16 ASCII hex chars")
        needed_budget = len(nonce) + probe_so_bytes_len
        if session.staged_bytes_total + needed_budget > MAX_STAGE_BUDGET_BYTES:
            raise RuntimeError(
                f"阶段 B 临时写入预算超出 64 KiB: {session.staged_bytes_total + needed_budget} B"
            )

        primary_err: BaseException | None = None
        try:
            rescued_prior_report_bytes, rescued_prior_tmp_bytes = _rescue_prior_report_temps(
                session, out_root
            )

            print("[Phase B] 暂存 nonce 并读回核验...", flush=True)
            session.stage_gate1_temp("a7c2_gate1.nonce", nonce)
            nonce_rb = session.read_path("/tmp/jiritsu/a7c2_gate1.nonce", missing=False)
            if nonce_rb != nonce:
                raise RuntimeError("a7c2_gate1.nonce 写后读回不匹配")

            print(
                f"[Phase B] 加载自毁探针 /tmp/jiritsu/libJit.so ({probe_so_bytes_len} B)...",
                flush=True,
            )
            session.stage_gate1_temp("libJit.so", probe_bytes)
            if session.read_path("/tmp/jiritsu/libJit.so", missing=True) is not None:
                raise RuntimeError("安全告警：/tmp/jiritsu/libJit.so 未执行自毁 unlink！")
            print(
                f"[Phase B] 已确认 libJit.so 立即自删，开始轮询机内报告（最长 {poll_timeout:.0f}s）...",
                flush=True,
            )

            poll_start = time.monotonic()
            deadline = poll_start + poll_timeout
            next_log_at = poll_start + 5.0
            raw_report: bytes | None = None
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"等待 Gate 1 探针报告超时（{poll_timeout:.0f}s）")
                raw_report = session.read_path("/tmp/jiritsu/a7c2_gate1.report", missing=True, deadline=deadline)
                if raw_report is not None:
                    elapsed = time.monotonic() - poll_start
                    print(
                        f"[Phase B] 已拉回 /tmp/jiritsu/a7c2_gate1.report ({len(raw_report)} B, 用时 {elapsed:.1f}s)。",
                        flush=True,
                    )
                    break
                now = time.monotonic()
                if now >= deadline:
                    raise TimeoutError(
                        f"等待 /tmp/jiritsu/a7c2_gate1.report 超时（{poll_timeout:.0f}s）"
                    )
                if now >= next_log_at:
                    print(
                        f"[Phase B] 机内正在计算全量 SHA-256 并写入报告... ({now - poll_start:.1f}s / {poll_timeout:.0f}s)",
                        flush=True,
                    )
                    next_log_at += 5.0
                time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))

            _write_verified(out_root / "gate1_probe_report.bin", raw_report)
            parsed_report = parse_gate1_report(raw_report, expected_nonce=nonce)

            checks = parsed_report["safety_checks"]
            for req_key in (
                "self_unlinked",
                "euid_zero",
                "detached_child",
                "preload_absent",
                "jbusy_absent",
                "usr_mount_ro",
                "all_hashes_ok",
                "nonce_verified",
            ):
                if not checks.get(req_key):
                    raise RuntimeError(f"Gate 1 探针安全检查未通过: {req_key}={checks.get(req_key)}")

            file_hashes = parsed_report["file_hashes"]
            for cam_path, phase_a_key in (
                ("/cp/cpapp-b.bin", "cpapp-b.bin"),
                ("/usr/bin/bootin.elf", "bootin.elf"),
            ):
                ph = file_hashes.get(cam_path)
                expected_sha = phase_a_files[phase_a_key]["sha256"]
                expected_size = phase_a_files[phase_a_key]["bytes"]
                if (
                    not ph
                    or ph.get("rc") != 0
                    or ph.get("size") != expected_size
                    or ph.get("sha256") != expected_sha
                ):
                    raise RuntimeError(
                        f"探针摘要与 Phase A 读回不一致 ({cam_path}): probe={ph}, phase_a=({expected_size}, {expected_sha})"
                    )

            for cam_path in LARGE_BINARY_TARGETS:
                ph = file_hashes.get(cam_path)
                off = OFFICIAL_201_FILES[cam_path]
                differs = (
                    ph is None
                    or ph.get("rc") != 0
                    or ph.get("size") != off["size"]
                    or ph.get("sha256") != off["sha256"]
                )
                if cam_path in pulled_large:
                    pa_info = pulled_large[cam_path]
                    if (
                        not ph
                        or ph.get("rc") != 0
                        or ph.get("size") != pa_info["bytes"]
                        or ph.get("sha256") != pa_info["sha256"]
                    ):
                        raise RuntimeError(
                            f"Phase A 已备份大文件与机内探针 SHA-256 不一致 ({cam_path}): probe={ph}, phase_a={pa_info}"
                        )
                    print(
                        f"[Phase B] 已交叉核验 {cam_path} 机内 SHA-256 与 Phase A 双份备份 100% 一致。",
                        flush=True,
                    )
                elif differs:
                    print(f"[Phase B] 检测到 {cam_path} 与官方 2.01 不同，自动双份回拉...", flush=True)
                    blob = session.read_path(cam_path, missing=False)
                    blob_sha = _sha256_hex(blob)
                    if ph and ph.get("rc") == 0 and (
                        len(blob) != ph.get("size") or blob_sha != ph.get("sha256")
                    ):
                        raise RuntimeError(
                            f"大文件回拉校验不符 ({cam_path}): got {blob_sha}, probe={ph.get('sha256')}"
                        )
                    bname = PurePosixPath(cam_path).name
                    info = _write_dual_verified(bname, blob, orig_dir, sec_root)
                    info["matches_official_201"] = False
                    info["pulled_in_phase"] = "B"
                    pulled_large[cam_path] = info
        except BaseException as exc:
            primary_err = exc
            raise
        finally:
            if getattr(session, "healthy", True):
                try:
                    cleanup_status = cleanup_gate1_temps(session)
                except BaseException as cleanup_exc:
                    if primary_err is None:
                        raise cleanup_exc
                    cleanup_status = {"error": str(cleanup_exc)}
            else:
                cleanup_status = {"skipped_unhealthy_session": "true"}

    # --- Phase C: Diff analysis & outputs ---
    print("[Phase C] 执行 cpapp-b.bin 空洞与 68 UXC 槽位差异分析...", flush=True)
    analyze_kwargs: dict[str, Any] = {
        "live_cp_path": orig_dir / "cpapp-b.bin",
        "live_uxc_dir": orig_dir / "uxc",
        "nflasha15_path": nflasha15_path,
    }
    if official_cp_path is not None:
        analyze_kwargs["official_cp_path"] = official_cp_path
    baseline_diff = analyze_live_baseline(**analyze_kwargs)

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "firmware_version_confirmed": "2.01",
        "camera_write_enabled": CAMERA_WRITE_ENABLED,
        "output_dir": str(out_root),
        "second_backup_dir": str(sec_root) if sec_root is not None else None,
        "identity": {
            "model": identity["model"],
            "serial_sha256": identity["serial_sha256"],
            "bk4_count": identity["bk4_count"],
            "version": identity.get("version", ""),
            "region": identity.get("region", ""),
        },
        "phase_a_backups": {
            "files": phase_a_files,
            "uxc_count": len(uxc_hashes),
            "uxc_files": uxc_hashes,
        },
        "phase_b_probe": {
            "skipped": bool(skip_jit_probe),
            "poll_timeout_seconds": poll_timeout,
            "rescued_prior_report_bytes": rescued_prior_report_bytes,
            "rescued_prior_tmp_bytes": rescued_prior_tmp_bytes,
            "staged_bytes_total": session.staged_bytes_total,
            "probe_so_bytes": probe_so_bytes_len,
            "probe_so_sha256": probe_so_sha256,
            "parsed_report": parsed_report,
            "large_binaries_pulled": pulled_large,
            "cleanup_status": cleanup_status,
        },
        "phase_c_baseline_diff": baseline_diff,
    }

    manifest_text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    _write_verified(out_root / "gate1_manifest.json", manifest_text.encode("utf-8"))

    if parsed_report is not None:
        md = render_gate1_markdown(parsed_report) + _render_phase_a_c_summary_md(manifest)
    else:
        md = (
            "# Gate 1 Read-Only Senser Backup Report (--skip-jit-probe)\n\n"
            "- Native `libJit.so` probe skipped (`0` bytes staged on camera).\n"
            + _render_phase_a_c_summary_md(manifest)
        )
    _write_verified(out_root / "GATE1_PROBE_REPORT.md", md.encode("utf-8"))
    print(f"[Phase C] 清单与报告写入完成: {out_root / 'GATE1_PROBE_REPORT.md'}", flush=True)
    return manifest


def run_dry_run(probe_so_path: Path = DEFAULT_PROBE_SO) -> int:
    """100% offline pre-flight checklist with zero USB imports."""
    probe_path = Path(probe_so_path)
    exists = probe_path.is_file()
    size = probe_path.stat().st_size if exists else 0
    size_ok = exists and (0 < size <= MAX_PROBE_SO_BYTES)
    probe_sha = _sha256_hex(probe_path.read_bytes()) if exists else None
    uxc_paths = discover_bank5_uxc_paths()

    print("=== A7C II (ILCE-7CM2 2.01) Gate 1 Read-Only Probe Dry-Run (100% OFFLINE) ===")
    print(f"CAMERA_WRITE_ENABLED = {CAMERA_WRITE_ENABLED}")
    print(f"Staging allowlist    = {sorted(GATE1_TEMP_ALLOWLIST)}")
    print(f"Max staging budget   = {MAX_STAGE_BUDGET_BYTES} B (64 KiB)")
    print(
        f"gate1_probe.so       = {probe_path} "
        f"(exists={exists}, size={size} B, cap<={MAX_PROBE_SO_BYTES} B, ok={size_ok})"
    )
    if probe_sha:
        print(f"gate1_probe.so sha256= {probe_sha}")
    print(f"Bank-5 UXC paths     = {len(uxc_paths)} files ({uxc_paths[0]} .. {uxc_paths[-1]})")
    print("\nOfficial 2.01 Core Baseline:")
    for path, meta in OFFICIAL_201_FILES.items():
        print(f"  - {path}: {meta['size']:,} B, sha256={meta['sha256']}")
    print("\nPre-flight & Phase Plan:")
    print("  [Pre]  Verify --confirm-battery-over-50, --confirm-firmware 2.01, empty/new --output-dir")
    print("  [Ph-A] Senser read-only backup: BK4 preset/saved, CP 0x02a40001/0x02a4000d,")
    print("         /setting/{Backup.bin,development.txt,mode/dmode}, cpapp-b.bin, bootin.elf, 68 UXCs")
    print("  [Ph-B] Stage nonce + gate1_probe.so (<= 64 KiB total, requires preload & jbusy absent),")
    print("         verify immediate libJit.so self-unlink, poll report, pull modified/large binaries, clean temps")
    print("  [Ph-C] Diff live cpapp-b.bin & 68 UXCs vs official 2.01 -> gate1_manifest.json + GATE1_PROBE_REPORT.md")
    return 0


def _build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Sony A7C II (2.01) Milestone 2 Gate 1 read-only live probe & backup"
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Run 100% offline pre-flight checklist (default if no live flag given)",
    )
    mode.add_argument(
        "--live",
        action="store_true",
        help="Connect via macOS USB and run Gate 1 read-only backup + probe",
    )
    mode.add_argument(
        "--cleanup-only",
        action="store_true",
        help="Connect via macOS USB solely to delete leftover Gate 1 temp files in /tmp/jiritsu",
    )
    ap.add_argument("--confirm-battery-over-50", action="store_true")
    ap.add_argument("--confirm-firmware", type=str, default=None)
    ap.add_argument("--output-dir", type=Path, default=None)
    ap.add_argument("--second-backup-dir", type=Path, default=None)
    ap.add_argument("--skip-jit-probe", action="store_true")
    ap.add_argument("--include-large-binaries", action="store_true")
    ap.add_argument("--poll-timeout", type=float, default=45.0)
    ap.add_argument("--probe-so", type=Path, default=DEFAULT_PROBE_SO)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    if args.live:
        _positive_finite(args.poll_timeout, "--poll-timeout")
        out_dir, second_dir = validate_live_guardrails(
            confirm_battery_over_50=args.confirm_battery_over_50,
            confirm_firmware=args.confirm_firmware,
            output_dir=args.output_dir,
            second_backup_dir=args.second_backup_dir,
            skip_jit_probe=args.skip_jit_probe,
            probe_so_path=args.probe_so,
        )
        with Gate1ReadOnlySession() as session:
            manifest = run_gate1_session(
                session,
                out_dir,
                second_backup_dir=second_dir,
                skip_jit_probe=args.skip_jit_probe,
                include_large_binaries=args.include_large_binaries,
                probe_so_path=args.probe_so,
                poll_timeout=args.poll_timeout,
            )
        print(
            f"[OK] Gate 1 complete: serial_sha256={manifest['identity']['serial_sha256']}, "
            f"manifest={out_dir / 'gate1_manifest.json'}"
        )
        return 0

    if args.cleanup_only:
        with Gate1ReadOnlySession() as session:
            status = cleanup_gate1_temps(session)
        print(f"[OK] Cleanup status: {json.dumps(status)}")
        return 0

    return run_dry_run(probe_so_path=args.probe_so)


if __name__ == "__main__":
    raise SystemExit(main())
