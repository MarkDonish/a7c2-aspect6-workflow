#!/usr/bin/env python3
"""Gate 3 Aspect6 host gate. Imports and dry runs never load USB/PMCA.

Camera operations require explicit CLI confirmations. Existing offline locks are
checked, never changed. A successful mocked run is not evidence of camera safety.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import struct
import sys
import time
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
APPLIER_DIR = TOOLS_DIR.parent
ASPECT6_DIR = APPLIER_DIR.parent
PHASE1_ROOT = ASPECT6_DIR.parent
for _path in (TOOLS_DIR, PHASE1_ROOT / "guard/m3/tools", PHASE1_ROOT / "guard/tools",
              PHASE1_ROOT / "guard/gate1/tools", ASPECT6_DIR / "integration"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import applier_codec as ac  # noqa: E402
import ard_tool as at  # noqa: E402
import aspect6_host_manager as a6hm  # noqa: E402
import aspect_transaction as tx  # noqa: E402
import build_aspect6_all as b6  # noqa: E402
import gate2_live_m3 as g2  # noqa: E402
import m3_host_manager as m3hm  # noqa: E402
import offline_paths  # noqa: E402

MAX_WORKER_SO_BYTES = a6hm.MAX_WORKER_SO_BYTES
MAX_A6_STAGE_BUDGET_BYTES = 131072
MAX_SESSION_WRITE_BYTES = 1024 * 1024
DEFAULT_WORKER_PATH = APPLIER_DIR / "build/aspect6_apply_worker.so"
DEFAULT_APPLIER_MANIFEST_PATH = APPLIER_DIR / "build/applier_build_manifest.json"
DEFAULT_AFD_PATH = a6hm.FORWARD_AFD_PATH
DEFAULT_FORWARD_ARD_PATH = a6hm.FORWARD_ARD_PATH
DEFAULT_ARD_PATH = b6.ARD_PATH
DEFAULT_MASTER_MANIFEST_PATH = b6.MASTER_MANIFEST
DEFAULT_ASPECT6_SPEC_PATH = g2.DEFAULT_ASPECT6_SPEC_PATH
VALID_OPS = ("precheck", "apply", "stage-apply", "stage-rollback", "status")
OP_CODES = {"precheck": ac.A6_OP_PRECHECK, "apply": ac.A6_OP_STAGE_EARLY_BOOT,
            "stage-apply": ac.A6_OP_STAGE_EARLY_BOOT, "stage-rollback": ac.A6_OP_STAGE_ROLLBACK}
GUARD_STATE_CAMERA_PATH = g2.GUARD_STATE_CAMERA_PATH
GUARD_ROLLBACK_ARD_CAMERA_PATH = g2.GUARD_ROLLBACK_ARD_CAMERA_PATH
GUARD_FORWARD_ARD_CAMERA_PATH = "/setting/a7c2_guard/forward.ard1"
GUARD_RESCUE_ONCE_CAMERA_PATH = g2.GUARD_RESCUE_ONCE_CAMERA_PATH
GUARD_SEN_ARMED_CAMERA_PATH = g2.GUARD_SEN_ARMED_CAMERA_PATH
TEMP_PREFIX = "/tmp/jiritsu/"
_CLEANUP_ORDER = ("a7c2_a6.req", "a7c2_a6.afd", "a7c2_a6.fard", "a7c2_a6.ard", "a7c2_a6.tmp",
                  "a7c2_a6.res", "libJit.so")
_READ_PATHS = {
    "preload": "/etc/ld.so.preload", "jbusy": "/tmp/jbusy",
    "libJit": TEMP_PREFIX + "libJit.so", "bootin": "/usr/bin/bootin.elf",
    "bootin_real": "/usr/bin/bootin.real.elf", "guard_state": GUARD_STATE_CAMERA_PATH,
    "rollback_ard1": GUARD_ROLLBACK_ARD_CAMERA_PATH, "rescue_once": GUARD_RESCUE_ONCE_CAMERA_PATH,
    "forward_ard1": GUARD_FORWARD_ARD_CAMERA_PATH,
    "sen_armed": GUARD_SEN_ARMED_CAMERA_PATH,
}


def __getattr__(name: str) -> Any:
    if name == "gmt":
        return g2.gmt
    raise AttributeError(name)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verified_write(path: Path, data: bytes) -> None:
    g2._write_verified(path, data)


def _write_json(path: Path, obj: dict[str, Any]) -> None:
    _verified_write(path, (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode())


def _positive_finite(value: float, name: str) -> None:
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and > 0: {value!r}")


def _locks(spec_path: Path) -> dict[str, bool]:
    values = {
        "CAMERA_WRITE_ENABLED": g2.gmt.CAMERA_WRITE_ENABLED,
        "M3_LIVE_DEVICE_ENABLED": m3hm.M3_LIVE_DEVICE_ENABLED,
        "aspect6_host_manager.ASPECT6_LIVE_DEVICE_ENABLED": a6hm.ASPECT6_LIVE_DEVICE_ENABLED,
        "build_aspect6_all.ASPECT6_LIVE_DEVICE_ENABLED": b6.ASPECT6_LIVE_DEVICE_ENABLED,
        "aspect6_spec.live_device_enabled": json.loads(Path(spec_path).read_text(encoding="utf-8")).get("live_device_enabled"),
    }
    for name, value in values.items():
        if value is not False:
            raise RuntimeError(f"{name} must remain False, got {value!r}")
    return values


def _bundle(afd_path: Path, ard_path: Path, master_path: Path, forward_ard_path: Path, *,
            baseline_dir: Path | None = None, profile: str = b6.DEFAULT_PROFILE,
            shim: dict[str, Any] | None = None) -> dict[str, Any]:
    def read_bounded(path: Path, limit: int) -> bytes:
        with Path(path).open("rb") as stream:
            raw = stream.read(limit + 1)
        if not 0 < len(raw) <= limit:
            raise ValueError(f"bundle size outside allowed range: {Path(path).name}")
        return raw

    afd_raw = read_bounded(afd_path, ac.A6_AFD_MAX_BYTES)
    ard_raw = read_bounded(ard_path, ac.A6_ARD_MAX_BYTES)
    forward_ard_raw = read_bounded(forward_ard_path, ac.A6_ARD_MAX_BYTES)
    afd, ard = ac.parse_afd(afd_raw), at.parse_ard(ard_raw)
    forward, reverse = afd["files"], ard["files"]
    forward_ard = at.parse_ard(forward_ard_raw)["files"]
    if not len(forward) == len(reverse) == len(forward_ard) == tx.FILES:
        raise ValueError("AFD1 and ARD1 file counts differ or are invalid")
    paths = set()
    writes = 0
    pre_linux_count = 0
    pre_linux_write_bytes = 0
    for fwd, rev, fard in zip(forward, reverse, forward_ard):
        path = fwd["target_path"]
        if (path in paths or fwd["entry_flags"] != at.default_entry_flags(path) or path != rev["target_path"] or fwd["entry_flags"] != rev["entry_flags"]
                or fwd["expected_before_size"] != rev["orig_size"]
                or fwd["expected_before_sha256"] != rev["orig_sha256"]
                or fard["target_path"] != path or fard["entry_flags"] != fwd["entry_flags"]
                or fard["orig_size"] != fwd["target_after_size"]
                or fard["orig_sha256"] != fwd["expected_after_sha256"]
                or fard["chunks"] != fwd["chunks"]):
            raise ValueError(f"AFD1/ARD1 target or original baseline mismatch: {path}")
        paths.add(path)
        for offset, data in rev["chunks"]:
            if offset > rev["orig_size"] or len(data) > rev["orig_size"] - offset:
                raise ValueError(f"ARD1 chunk outside original file: {path}")
        chunk_bytes = sum(len(data) for _, data in fwd["chunks"])
        writes += chunk_bytes
        if not (fard["entry_flags"] & at.ARD_ENTRY_ON_USR):
            pre_linux_count += 1
            pre_linux_write_bytes += chunk_bytes
    legacy = shim is None and profile == b6.DEFAULT_PROFILE and baseline_dir is None
    baseline = b6._baseline(profile, None).resolve() if legacy else a6hm.resolve_baseline(profile, baseline_dir)
    master = a6hm.check_master(forward, ard_raw, writes, Path(master_path), profile, baseline)
    transaction = None
    if shim is not None:
        transaction = tx.describe(forward_ard_raw, ard_raw)
        a6hm.check_transaction(master, transaction, afd_raw, profile)
        if (shim["tx_generation"] != transaction["generation"] or shim["forward_sha256"] != transaction["forward_sha256"]
                or shim["rollback_sha256"] != transaction["rollback_sha256"]):
            raise ValueError("Shim tx_generation or ARD digest mismatch")
    if legacy:
        plan = b6.file_plan()
        if len(plan) != tx.FILES:
            raise ValueError("bundle does not match the supported 73-file profile")
        for source, fwd in zip(plan, forward):
            if (source["target"] != fwd["target_path"] or source["live_size"] != fwd["expected_before_size"]
                    or source["live_sha256"] != fwd["expected_before_sha256"].hex()
                    or source["patched_sha256"] != fwd["expected_after_sha256"].hex()):
                raise ValueError(f"bundle does not match pinned preimage: {source['target']}")
    sources = a6hm.baseline_sources(profile, baseline, master["files"])
    for fwd, rev in zip(forward, reverse):
        with sources[fwd["target_path"]].open("rb") as stream:
            before = bytearray(stream.read(fwd["expected_before_size"] + 1))
        _verify_roundtrip(before, fwd, rev)
    return {"afd_bytes": afd_raw, "ard_bytes": ard_raw, "file_count": len(forward),
            "transaction": transaction,
            "pre_linux_count": pre_linux_count, "pre_linux_write_bytes": pre_linux_write_bytes,
            "forward_ard_bytes": forward_ard_raw, "forward_ard_sha256": _sha(forward_ard_raw),
            "rollback_write_bytes": sum(len(chunk) for rec in reverse for _, chunk in rec["chunks"]),
            "forward_write_bytes": writes, "afd_sha256": _sha(afd_raw), "ard_sha256": _sha(ard_raw)}


def _verify_roundtrip(image: bytearray, forward: dict, reverse: dict) -> None:
    """Verify the exact package bytes in memory, starting from a checked local snapshot."""
    if (len(image) != forward["expected_before_size"] or
            hashlib.sha256(image).digest() != forward["expected_before_sha256"]):
        raise ValueError(f"local preimage mismatch: {forward['target_path']}")
    for entry, size, digest in (
        (forward, forward["target_after_size"], forward["expected_after_sha256"]),
        (reverse, reverse["orig_size"], reverse["orig_sha256"]),
    ):
        if abs(size - len(image)) >= MAX_SESSION_WRITE_BYTES:
            raise ValueError("file length delta exceeds session budget")
        if size > len(image):
            image.extend(bytes(size - len(image)))
        else:
            del image[size:]
        for offset, data in entry["chunks"]:
            if offset > size or len(data) > size - offset:
                raise ValueError("bundle chunk exceeds endpoint")
            image[offset:offset + len(data)] = data
        if hashlib.sha256(image).digest() != digest:
            raise ValueError(f"bundle endpoint SHA-256 mismatch: {forward['target_path']}")


def validate_gate3_guardrails(
    *, op: str | None = None, confirm_gate2_passed: bool = False,
    confirm_battery_over_50: bool = False, confirm_firmware: str | None = None,
    output_dir: Path | None = None, poll_timeout: float = 120.0,
    worker_so_path: Path = DEFAULT_WORKER_PATH, manifest_path: Path = DEFAULT_APPLIER_MANIFEST_PATH,
    bootin_shim_path: Path = m3hm.BOOTIN_SHIM_PATH, afd_path: Path = DEFAULT_AFD_PATH,
    ard_path: Path = DEFAULT_ARD_PATH, master_manifest_path: Path = DEFAULT_MASTER_MANIFEST_PATH,
    forward_ard_path: Path = DEFAULT_FORWARD_ARD_PATH,
    universal_dir: Path | None = None, baseline_dir: Path | None = None,
    profile: str = "auto", guard_abi: str = "auto",
    aspect6_spec_path: Path = DEFAULT_ASPECT6_SPEC_PATH, require_live_confirmations: bool = True,
) -> dict[str, Any]:
    """Validate locks, explicit live consent, pinned artifacts, and payload budgets."""
    locks = _locks(aspect6_spec_path)
    _positive_finite(poll_timeout, "poll_timeout")
    if op is not None and op not in VALID_OPS:
        raise ValueError(f"invalid operation: {op!r}")
    if require_live_confirmations:
        if not confirm_gate2_passed or not confirm_battery_over_50 or confirm_firmware != "2.01":
            raise ValueError("--live requires --confirm-gate2-passed, --confirm-battery-over-50 and --confirm-firmware 2.01")
        if op not in VALID_OPS or output_dir is None:
            raise ValueError("--live requires --op and a new or empty --output-dir")
    out = g2._check_empty_or_new_dir(Path(output_dir), "output_dir") if output_dir is not None else None
    abi = g2._resolve_guard_abi(guard_abi, universal_dir)
    v2 = abi == "v2"
    if v2:
        root = Path(universal_dir).resolve(strict=True)
        shim = g2._verify_v2_shim(root)
        resolved = shim["resolved_profile"]
        if resolved not in offline_paths.VALID_PROFILES or profile not in ("auto", resolved):
            raise ValueError("Requested profile differs from universal build summary")
        directory = root / "bundle"
        afd_path, ard_path, master_manifest_path, forward_ard_path = (
            directory / path.name for path in (DEFAULT_AFD_PATH, DEFAULT_ARD_PATH,
                                                DEFAULT_MASTER_MANIFEST_PATH, DEFAULT_FORWARD_ARD_PATH)
        )
        for path in (afd_path, ard_path, master_manifest_path, forward_ard_path):
            if path.resolve(strict=True) != path or not path.is_file():
                raise ValueError(f"Invalid universal bundle input: {path.name}")
    else:
        shim = g2._verify_bootin_shim(bootin_shim_path)
        resolved = b6.DEFAULT_PROFILE if profile == "auto" else profile
    worker, worker_raw = a6hm.verified_worker(worker_so_path, manifest_path)
    bundle = _bundle(afd_path, ard_path, master_manifest_path, forward_ard_path,
                     baseline_dir=baseline_dir, profile=resolved, shim=shim if v2 else None)
    base = len(worker_raw) + (ac.A6_REQ_V2_SIZE if v2 else ac.A6_REQ_SIZE) + len(bundle["ard_bytes"])
    stage = base + len(bundle["forward_ard_bytes"])
    budgets = {"precheck": stage if v2 else base + len(bundle["afd_bytes"]), "apply": stage,
               "stage-apply": stage, "stage-rollback": base, "status": 0}
    if max(budgets.values()) > MAX_A6_STAGE_BUDGET_BYTES:
        raise ValueError(f"Aspect6 staging budget exceeded: {budgets}")
    # Upper estimate of user data for this bounded scenario (two reverse passes).
    # Filesystem journal, FTL, and writes outside the transaction are not measured here.
    ledger = a6hm.worker_ledger(bundle["transaction"], len(worker_raw)) if v2 else None
    total = ledger["upper_bytes"] if v2 else (
        max(budgets.values()) + len(bundle["ard_bytes"]) + len(bundle["forward_ard_bytes"])
        + 12 * at.STRUCT_STATE.size + ac.A6_RES_SIZE + bundle["forward_write_bytes"]
        + 2 * bundle["rollback_write_bytes"])
    if total >= MAX_SESSION_WRITE_BYTES:
        raise ValueError(f"Aspect6 session write budget exceeded: {total}")
    return {"ok": True, "op": op, "output_dir": out, "locks": locks, "bootin_shim": shim,
            "guard_abi": abi, "resolved_profile": resolved, "tx_generation": shim.get("tx_generation"),
            "v2_logical_write_budget": ledger,
            "worker": worker, "file_count": bundle["file_count"],
            "pre_linux_count": bundle["pre_linux_count"],
            "pre_linux_write_bytes": bundle["pre_linux_write_bytes"],
            "afd_sha256": bundle["afd_sha256"],
            "ard_sha256": bundle["ard_sha256"], "afd_bytes": len(bundle["afd_bytes"]),
            "forward_ard_sha256": bundle["forward_ard_sha256"], "forward_ard_bytes": len(bundle["forward_ard_bytes"]),
            "ard_bytes": len(bundle["ard_bytes"]), "op_stage_budgets_bytes": budgets,
            "total_session_write_bytes": total, "_worker_bytes": worker_raw,
            "_afd_bytes": bundle["afd_bytes"], "_ard_bytes": bundle["ard_bytes"],
            "_forward_ard_bytes": bundle["forward_ard_bytes"]}


class Gate3Aspect6Session(g2.Gate2M3Session):
    """Pinned Gate 2 transport with an Aspect6-only staging allowlist."""

    def stage_m3_temp(self, name: str, data: bytes) -> None:
        raise RuntimeError("Gate 3 does not stage M3 files")

    def delete_m3_temp(self, name: str) -> None:
        raise RuntimeError("Gate 3 does not delete M3 files")

    def stage_a6_temp(self, name: str, data: bytes) -> None:
        if name not in ac.A6_TEMP_ALLOWLIST:
            raise ValueError(f"not in A6_TEMP_ALLOWLIST: {name!r}")
        if not isinstance(data, (bytes, bytearray)) or not data:
            raise ValueError("empty or invalid staging payload")
        if self.staged_bytes_total + len(data) > MAX_A6_STAGE_BUDGET_BYTES:
            raise RuntimeError("Aspect6 staging budget exceeded")
        for path in ("/etc/ld.so.preload", "/tmp/jbusy", TEMP_PREFIX + name):
            if self.read_path(path, missing=True) is not None:
                raise RuntimeError(f"unsafe or occupied staging path: {path}")
        self.staged_bytes_total += len(data)
        self._select_jiritsu(TEMP_PREFIX + name)
        self._jiritsu(16, b"\x00\xff\x00" + bytes(data))
        if name != "libJit.so":
            actual = self.read_path(TEMP_PREFIX + name, missing=True)
            if actual is None or len(actual) != len(data) or _sha(actual) != _sha(bytes(data)):
                raise RuntimeError(f"staging readback SHA-256 mismatch: {name}")

    def delete_a6_temp(self, name: str) -> None:
        if name not in ac.A6_TEMP_ALLOWLIST:
            raise ValueError(f"not in A6_TEMP_ALLOWLIST: {name!r}")
        self._select_jiritsu(TEMP_PREFIX + name)
        self._jiritsu(18, b"\x00\xff")


def cleanup_gate3_temps(session: Gate3Aspect6Session) -> dict[str, str]:
    status = {}
    for name in _CLEANUP_ORDER:
        path = TEMP_PREFIX + name
        if session.read_path(path, missing=True) is None:
            status[name] = "absent"
            continue
        session.delete_a6_temp(name)
        if session.read_path(path, missing=True) is not None:
            raise RuntimeError(f"failed to clean up {path}")
        status[name] = "deleted_and_verified_absent"
    return status


def _snapshot(session: Gate3Aspect6Session,
              tx_generation: str | None = None) -> tuple[dict[str, Any], dict[str, bytes | None]]:
    raw = {key: session.read_path(path, missing=True) for key, path in _READ_PATHS.items()}
    info = {key: g2._presence_info(value) for key, value in raw.items()}
    info["guard_state"] = g2._decode_guard_state(raw["guard_state"], tx_generation)
    return info, raw


def _preflight(session: Gate3Aspect6Session, before: dict[str, Any], allow_already: bool,
               op_name: str, shim: dict[str, Any]) -> None:
    for name in ("preload", "jbusy", "libJit"):
        if before[name]["present"]:
            raise RuntimeError(f"preflight found {name}; refusing to stage")
    for name in ac.A6_TEMP_ALLOWLIST - {"libJit.so"}:
        if session.read_path(TEMP_PREFIX + name, missing=True) is not None:
            raise RuntimeError(f"preflight found existing temp file: {name}")
    if before["bootin"]["sha256"] != shim["sha256"]:
        raise RuntimeError("preflight bootin.elf is not the pinned shim")
    if before["bootin_real"]["sha256"] != m3hm.STOCK_BOOTIN_SHA256:
        raise RuntimeError("preflight bootin.real.elf is not the pinned stock image")
    state = before["guard_state"]["decoded"]
    if "tx_generation" in shim:
        # Keep the same phase transitions as a6_v2_state_allows_request.
        phase = state["phase"] if state else None
        if op_name == "stage-rollback":
            allowed = phase in ("committed", "rolled_back", "ready", "trial", "recovering", "hold")
        else:
            clean = not any(before[k]["present"] for k in ("guard_state", "forward_ard1", "rollback_ard1"))
            allowed = clean or phase == "rolled_back" or (allow_already and phase == "committed")
        if not allowed:
            raise RuntimeError(f"preflight v2 GuardState is invalid or unsafe for {op_name}: {phase}")
        return
    if op_name != "stage-rollback" and state and state["mode"] == at.MODE_ROLLED_BACK and state["last_event"] in (
        at.EVENT_ROLLBACK_FAILED, at.EVENT_FASTBOOT_DOUBLE_CRASH,
        at.EVENT_FASTBOOT_RETRY_EXCEEDED, at.EVENT_FASTBOOT_RESCUE_TRIGGER,
    ):
        raise RuntimeError("preflight GuardState cannot prove a completed rollback")
    inactive = (state and state["mode"] in (at.MODE_DISABLED, at.MODE_ROLLED_BACK)
                and state["boot_pending"] == 0 and not state["flags"] & at.FLAG_PENDING_FORWARD)
    if op_name == "stage-rollback":
        rollback_ok = inactive or (state and state["mode"] in (at.MODE_FLASH_DELTA, at.MODE_RECOVERY_REQUIRED)
                                   and state["boot_pending"] in (0, 1))
        if not rollback_ok:
            raise RuntimeError(f"preflight GuardState is absent, corrupt or unsafe for stage-rollback: {state!r}")
        return
    resume = (state and allow_already and state["mode"] == at.MODE_FLASH_DELTA
              and state["boot_pending"] == 0 and not state["flags"] & at.FLAG_PENDING_FORWARD)
    if not inactive and not resume:
        raise RuntimeError(f"preflight GuardState is absent, corrupt or not inactive: {state!r}")


def _request(op: str, flags: int, nonce: bytes, info: dict[str, Any]) -> bytes:
    stage = op in ("apply", "stage-apply")
    rollback = op == "stage-rollback"
    v2 = info["guard_abi"] == "v2"
    if v2:
        state = tx.state_bytes(info["tx_generation"], tx.RECOVERING if rollback else tx.QUEUED)
    elif stage:
        state = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0,
                              flags=at.FLAG_WBI_DROP | at.FLAG_PENDING_FORWARD,
                              health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH).to_bytes()
    else:
        state = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1,
                              flags=at.FLAG_WBI_DROP,
                              health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH if rollback else at.EVENT_NONE).to_bytes()
    if rollback:
        afd_size, afd_sha = 0, b"\x00" * 32
    elif v2 or stage:
        afd_size, afd_sha = info["forward_ard_bytes"], info["forward_ard_sha256"]
    else:
        afd_size, afd_sha = info["afd_bytes"], info["afd_sha256"]
    pack = ac.pack_a6_request_v2 if v2 else ac.pack_a6_request
    return pack(op=OP_CODES[op], flags=flags, nonce=nonce, expected_stock_bootin_sha256=m3hm.STOCK_BOOTIN_SHA256,
                expected_shim_sha256=info["bootin_shim"]["sha256"], armed_state_payload=state,
                ard_size=info["ard_bytes"], ard_sha256=info["ard_sha256"], afd_size=afd_size, afd_sha256=afd_sha)


def _v2_checks(op: str, result: dict, info: dict, before: dict, after: dict, flags: int) -> dict[str, bool]:
    rollback = op == "stage-rollback"
    maximum_already = info["file_count"] if rollback or flags & ac.A6_REQ_FLAG_ALLOW_ALREADY_APPLIED else 0
    checks = {
        "files_verified": result["files_verified"] == info["file_count"],
        "all_files_verified": bool(result["flags"] & ac.A6_RES_FLAG_ALL_FILES_VERIFIED),
        "no_userspace_target_writes": result["files_applied"] == 0,
        "already_applied": 0 <= result["files_already_applied"] <= maximum_already,
    }
    if op == "precheck":
        installed = ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED | ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED | ac.A6_RES_FLAG_STATE_ARMED
        checks["precheck_no_install"] = not (result["flags"] & installed)
        checks["precheck_unchanged"] = all(before[key] == after[key]
                                           for key in ("guard_state", "rollback_ard1", "forward_ard1"))
        return checks
    expected = tx.state_bytes(info["tx_generation"], tx.RECOVERING if rollback else tx.QUEUED)
    state = after["guard_state"]
    checks.update({
        "guard_state": state["decoded"] is not None and state["sha256"] == _sha(expected),
        "rollback_worker_hash": result["rollback_ard_sha256"] == info["ard_sha256"],
        "rollback_readback": after["rollback_ard1"]["sha256"] == info["ard_sha256"],
        "wbi_mode_after": result["wbi_mode_after"] == "0",
    })
    if rollback:
        checks["forward_absent"] = not after["forward_ard1"]["present"]
        checks["no_forward_flag"] = not (result["flags"] & ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED)
    else:
        checks["forward_readback"] = after["forward_ard1"]["sha256"] == info["forward_ard_sha256"]
    return checks


def _assert_result(op: str, result: dict[str, Any], info: dict[str, Any],
                   before: dict[str, Any], after: dict[str, Any], flags: int) -> None:
    required = (ac.A6_RES_FLAG_PRELOAD_ABSENT | ac.A6_RES_FLAG_JBUSY_ABSENT |
                ac.A6_RES_FLAG_USR_RO_INITIAL | ac.A6_RES_FLAG_USR_RO_FINAL | ac.A6_RES_FLAG_M3_GUARD_VERIFIED)
    if op in ("apply", "stage-apply", "stage-rollback"):
        required |= (ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED | ac.A6_RES_FLAG_STATE_ARMED |
                     ac.A6_RES_FLAG_ALL_FILES_VERIFIED)
        if op != "stage-rollback":
            required |= ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED
        if flags & ac.A6_REQ_FLAG_WBI_DROP:
            required |= ac.A6_RES_FLAG_WBI_DROPPED
    checks = {
        "result_abi": result["version"] == (ac.A6_ABI_VERSION_V2 if info["guard_abi"] == "v2" else ac.A6_ABI_VERSION),
        "flags": result["flags"] & required == required,
        "no_remount_busy": not result["flags"] & ac.A6_RES_FLAG_REMNT_RO_EBUSY,
        "status_rc": result["status_rc"] == 0, "step_failed": result["step_failed"] == 0,
        "failed_file_index": result["failed_file_index"] == -1, "files_total": result["files_total"] == info["file_count"],
        "unlink_rc": result["unlink_rc"] == 0, "euid": result["euid"] == 0,
        "child_pid": result["parent_pid"] > 0 and result["child_pid"] > 0 and result["parent_pid"] != result["child_pid"],
        "worker_bootin": result["bootin_sha256"] == info["bootin_shim"]["sha256"],
        "worker_bootin_real": result["bootin_real_sha256"] == m3hm.STOCK_BOOTIN_SHA256,
        "readback_bootin": after["bootin"]["sha256"] == info["bootin_shim"]["sha256"],
        "readback_bootin_real": after["bootin_real"]["sha256"] == m3hm.STOCK_BOOTIN_SHA256,
    }
    if info["guard_abi"] == "v2":
        checks.update(_v2_checks(op, result, info, before, after, flags))
    elif op in ("apply", "stage-apply"):
        state = after["guard_state"]["decoded"] or {}
        rb = after["rollback_ard1"]
        fw = after["forward_ard1"]
        plc = info["pre_linux_count"]
        if flags & ac.A6_REQ_FLAG_ALLOW_ALREADY_APPLIED:
            counts_ok = (0 <= result["files_applied"] <= plc
                         and result["files_applied"] + result["files_already_applied"] == plc)
        else:
            counts_ok = result["files_applied"] == plc and result["files_already_applied"] == 0
        checks.update({"file_counts": counts_ok,
                       "files_verified": result["files_verified"] == info["file_count"],
                       "rollback_readback": rb["bytes"] == info["ard_bytes"] and rb["sha256"] == info["ard_sha256"],
                       "forward_readback": fw["bytes"] == info["forward_ard_bytes"] and fw["sha256"] == info["forward_ard_sha256"],
                       "rollback_worker_hash": result["rollback_ard_sha256"] == info["ard_sha256"],
                       "guard_state": state.get("mode") == at.MODE_FLASH_DELTA and state.get("boot_pending") == 0
                       and state.get("flags", 0) & at.FLAG_PENDING_FORWARD
                       and state.get("last_event") == at.EVENT_ARMED_FLASH and state.get("health_delay_sec") == 25,
                       "wbi_mode_after": not flags & ac.A6_REQ_FLAG_WBI_DROP or result["wbi_mode_after"] == "0"})
    elif op == "stage-rollback":
        state = after["guard_state"]["decoded"] or {}
        rb = after["rollback_ard1"]
        plc = info["pre_linux_count"]
        counts_ok = (0 <= result["files_applied"] <= plc
                     and result["files_applied"] + result["files_already_applied"] == plc)
        checks.update({"no_forward_flag": not (result["flags"] & ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED),
                       "file_counts": counts_ok,
                       "files_verified": result["files_verified"] == info["file_count"],
                       "rollback_readback": rb["bytes"] == info["ard_bytes"] and rb["sha256"] == info["ard_sha256"],
                       "forward_absent": not after["forward_ard1"]["present"],
                       "rollback_worker_hash": result["rollback_ard_sha256"] == info["ard_sha256"],
                       "guard_state": state.get("mode") == at.MODE_FLASH_DELTA and state.get("boot_pending") == 1
                       and not (state.get("flags", 0) & at.FLAG_PENDING_FORWARD)
                       and bool(state.get("flags", 0) & at.FLAG_WBI_DROP)
                       and state.get("last_event") == at.EVENT_ARMED_FLASH and state.get("health_delay_sec") == 25,
                       "wbi_mode_after": not flags & ac.A6_REQ_FLAG_WBI_DROP or result["wbi_mode_after"] == "0"})
    else:
        checks.update({"precheck_no_files_written": result["files_applied"] == 0 and result["files_verified"] == 0,
                       "precheck_state_unchanged": before["guard_state"] == after["guard_state"],
                       "precheck_rollback_unchanged": before["rollback_ard1"] == after["rollback_ard1"]})
    failures = [key for key, passed in checks.items() if not passed]
    if failures:
        raise RuntimeError(f"Gate 3 {op} post-op invariant failed: {', '.join(failures)}")


def _render(report: dict[str, Any]) -> str:
    return (f"# A7C II Aspect6 Gate 3：{report['op_name']}\n\n"
            f"- 校验通过：{report['ok']}\n- 暂存字节：{report['staged_bytes_total']}\n"
            f"- 错误：{report.get('assertion_error') or report.get('error') or '无'}\n\n"
            f"## 下一步\n\n{report['next_physical_step']}\n")


def _persist(out: Path, report: dict[str, Any], raw_result: bytes | None,
             state_raw: bytes | None) -> None:
    if raw_result is not None:
        _verified_write(out / "raw_a6_result.bin", raw_result)
    if state_raw is not None:
        _verified_write(out / "state.bin", state_raw)
    _write_json(out / "guard_state_readback.json", report["readback"])
    _verified_write(out / "a6_result.md", _render(report).encode())
    _write_json(out / "a6_result.json", report)


def run_gate3_op(session: Gate3Aspect6Session, op_name: str, output_dir: Path, *,
                 worker_so_path: Path = DEFAULT_WORKER_PATH, manifest_path: Path = DEFAULT_APPLIER_MANIFEST_PATH,
                 bootin_shim_path: Path = m3hm.BOOTIN_SHIM_PATH, afd_path: Path = DEFAULT_AFD_PATH,
                 ard_path: Path = DEFAULT_ARD_PATH, master_manifest_path: Path = DEFAULT_MASTER_MANIFEST_PATH,
                 forward_ard_path: Path = DEFAULT_FORWARD_ARD_PATH,
                 universal_dir: Path | None = None, baseline_dir: Path | None = None,
                 profile: str = "auto", guard_abi: str = "auto",
                 aspect6_spec_path: Path = DEFAULT_ASPECT6_SPEC_PATH, poll_timeout: float = 120.0,
                 poll_interval: float = 0.5, wbi_drop: bool = True,
                 allow_already_applied: bool = False, cleanup_temps: bool = False) -> dict[str, Any]:
    """Run one operation; retain readbacks and raw results before any assertions."""
    v2_req = universal_dir is not None and guard_abi != "v1"
    unlocked = bool(
        v2_req
        and getattr(session, "_universal_live_unlocked", False) is True
        and os.environ.get("A7C2_UNLOCK_UNIVERSAL_LIVE") == "1"
    )
    if op_name in ("apply", "stage-apply") and getattr(session, "_live_usb", False) and not unlocked:
        raise RuntimeError("Offline review candidate: pre-Linux recovery has not been verified")
    if (universal_dir is not None or guard_abi == "v2") and getattr(session, "_live_usb", False) and not unlocked:
        raise RuntimeError("Universal Gate 3 is offline only")
    if op_name == "status" and cleanup_temps:
        raise ValueError("status is read-only; cleanup is a separate operation")
    if op_name not in VALID_OPS:
        raise ValueError(f"invalid operation: {op_name!r}")
    if op_name in ("apply", "stage-apply", "stage-rollback") and not wbi_drop:
        raise ValueError("early-boot staging or rollback requires WBI drop")
    _positive_finite(poll_interval, "poll_interval")
    info = validate_gate3_guardrails(op=op_name, output_dir=output_dir, poll_timeout=poll_timeout,
                                    worker_so_path=worker_so_path, manifest_path=manifest_path,
                                    bootin_shim_path=bootin_shim_path, afd_path=afd_path, ard_path=ard_path,
                                    forward_ard_path=forward_ard_path,
                                    universal_dir=universal_dir, baseline_dir=baseline_dir,
                                    profile=profile, guard_abi=guard_abi,
                                    master_manifest_path=master_manifest_path, aspect6_spec_path=aspect6_spec_path,
                                    require_live_confirmations=False)
    out = info["output_dir"]
    generation = info["tx_generation"]
    v2 = info["guard_abi"] == "v2"
    out.mkdir(parents=True, exist_ok=True)
    before: dict[str, Any] = {}
    before_raw: dict[str, bytes | None] = {}
    try:
        before, before_raw = _snapshot(session, generation)
        if op_name != "status":
            _preflight(session, before, allow_already_applied, op_name, info["bootin_shim"])
    except BaseException as exc:
        _write_json(out / "guard_state_readback.json", {"op_name": op_name, "aborted_precheck": True,
                                                        "before": before, "error": str(exc)})
        raise
    flags = 0
    if op_name != "status":
        if wbi_drop and not (v2 and op_name == "precheck"):
            flags |= ac.A6_REQ_FLAG_WBI_DROP
        if allow_already_applied:
            flags |= ac.A6_REQ_FLAG_ALLOW_ALREADY_APPLIED
    report: dict[str, Any] = {"schema_version": 1, "scope": "gate3_aspect6", "ok": False,
                              "guard_abi": info["guard_abi"], "tx_generation": generation,
                              "resolved_profile": info["resolved_profile"],
                              "total_session_write_bytes": info["total_session_write_bytes"],
                              "assertion_error": None, "error": None, "op_name": op_name,
                              "created_at_utc": datetime.now(timezone.utc).isoformat(),
                              "identity": g2._report_identity(session), "effective_flags": flags,
                              "staged_bytes_total": 0, "staged_files": {}, "cleanup_status": {}, "result": None,
                              "readback": {"op_name": op_name, "aborted_precheck": False, "before": before, "after": before},
                              "next_physical_step": "先检查已保存的状态和错误证据，确认后再决定后续操作。"}
    raw_result: bytes | None = None
    state_raw = before_raw.get("guard_state")
    error: BaseException | None = None
    start_bytes = session.staged_bytes_total
    if op_name != "status":
        nonce = os.urandom(16)
        try:
            if op_name == "stage-rollback":
                stage_items = (("a7c2_a6.ard", info["_ard_bytes"]),
                               ("a7c2_a6.req", _request(op_name, flags, nonce, info)),
                               ("libJit.so", info["_worker_bytes"]))
            else:
                forward_item = (("a7c2_a6.afd", info["_afd_bytes"]) if op_name == "precheck" and not v2
                                else ("a7c2_a6.fard", info["_forward_ard_bytes"]))
                stage_items = (forward_item, ("a7c2_a6.ard", info["_ard_bytes"]),
                               ("a7c2_a6.req", _request(op_name, flags, nonce, info)),
                               ("libJit.so", info["_worker_bytes"]))
            for name, payload in stage_items:
                session.stage_a6_temp(name, payload)
                report["staged_files"][name] = len(payload)
            if session.read_path(TEMP_PREFIX + "libJit.so", missing=True) is not None:
                raise RuntimeError("libJit.so did not self-unlink immediately")
            deadline = time.monotonic() + poll_timeout
            while True:
                raw_result = session.read_path(TEMP_PREFIX + "a7c2_a6.res", missing=True)
                if raw_result is not None:
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"timed out waiting for Aspect6 worker ({poll_timeout}s)")
                time.sleep(min(poll_interval, max(0, deadline - time.monotonic())))
            # Persist immediately, including malformed or CRC-invalid bytes.
            _verified_write(out / "raw_a6_result.bin", raw_result)
            result = ac.parse_a6_result(raw_result, expected_nonce=nonce)
            if result["op"] != OP_CODES[op_name]:
                raise ValueError("worker result operation mismatch")
            result["nonce"] = result["nonce"].hex()
            report["result"] = result
        except BaseException as exc:
            error = exc
        finally:
            report["staged_bytes_total"] = session.staged_bytes_total - start_bytes
            try:
                report["cleanup_status"] = cleanup_gate3_temps(session)
            except BaseException as exc:
                report["cleanup_status"] = {"error": str(exc)}
                if error is None:
                    error = exc
        try:
            after, after_raw = _snapshot(session, generation)
            report["readback"]["after"] = after
            state_raw = after_raw["guard_state"]
        except BaseException as exc:
            report["readback"]["after"] = None
            state_raw = None
            if error is None:
                error = exc
    else:
        raw_req = session.read_path(TEMP_PREFIX + "a7c2_a6.req", missing=True)
        raw_result = session.read_path(TEMP_PREFIX + "a7c2_a6.res", missing=True)
        if raw_req is not None:
            _verified_write(out / "raw_a6_request.bin", raw_req)
        if raw_result is not None:
            _verified_write(out / "raw_a6_result.bin", raw_result)
            try:
                unpack = ac.unpack_a6_request_v2 if v2 else ac.unpack_a6_request
                exp_nonce = unpack(raw_req)["nonce"] if raw_req is not None else None
                parsed_res = ac.parse_a6_result(raw_result, expected_nonce=exp_nonce)
                if parsed_res["version"] != (ac.A6_ABI_VERSION_V2 if v2 else ac.A6_ABI_VERSION):
                    raise ValueError("Saved result ABI mismatch")
                parsed_res["nonce"] = parsed_res["nonce"].hex()
                report["result"] = parsed_res
                report["recovered_result_nonce_verified"] = exp_nonce is not None
            except (ValueError, KeyError, TypeError, struct.error) as parse_exc:
                report["recovered_result_parse_error"] = str(parse_exc)
    report["error"] = str(error) if error else None
    _persist(out, report, raw_result, state_raw)
    if error is not None:
        raise error
    try:
        after = report["readback"]["after"]
        if v2 and report["staged_bytes_total"] != info["op_stage_budgets_bytes"][op_name]:
            raise RuntimeError("Gate 3 v2 staging byte count mismatch")
        if op_name == "status":
            if any(after[name]["present"] for name in ("preload", "jbusy", "libJit")):
                raise RuntimeError("status found preload, jbusy, or libJit.so")
            if "recovered_result_parse_error" in report:
                raise RuntimeError("status found an invalid saved result")
            if after["guard_state"]["present"] and after["guard_state"]["decoded"] is None:
                raise RuntimeError("status GuardState is invalid")
            if v2 and (after["bootin"]["sha256"] != info["bootin_shim"]["sha256"]
                       or after["bootin_real"]["sha256"] != m3hm.STOCK_BOOTIN_SHA256):
                raise RuntimeError("status boot image mismatch")
            if v2:
                phase = (after["guard_state"]["decoded"] or {}).get("phase")
                if phase == "queued" and after["forward_ard1"]["sha256"] != info["forward_ard_sha256"]:
                    raise RuntimeError("status queued forward archive mismatch")
                if phase in ("queued", "recovering") and after["rollback_ard1"]["sha256"] != info["ard_sha256"]:
                    raise RuntimeError("status rollback archive mismatch")
        else:
            _assert_result(op_name, report["result"], info, before, after, flags)
    except BaseException as exc:
        report["assertion_error"] = str(exc)
        _persist(out, report, raw_result, state_raw)
        raise
    report["ok"] = True
    if v2:
        step = {
            "precheck": "请核对全部 73 个目标的预检结果及正向包、回退包的事务代次。",
            "stage-apply": "正向事务已排队，尚未应用。冷启动后请复查 committed 状态及全部 73 个目标的摘要。",
            "stage-rollback": "回退事务已排队。冷启动后请复查 rolled_back 状态，逐一核对全部 73 个目标与本机基线。",
            "status": "请检查事务状态及全部 73 个目标的独立读回结果，单凭状态无法确认文件内容。",
        }["stage-apply" if op_name == "apply" else op_name]
        report["next_physical_step"] = g2._v2_next_step("请核对 aspect_tx_shim.elf 的摘要。" + step)
    elif op_name in ("apply", "stage-apply"):
        report["next_physical_step"] = ("拔下 USB，关闭相机，取出电池并静置至少 60 秒"
                                        "（让主板电容彻底放电以冷重载协处理器 CP 与 AVCAM，"
                                        "仅拨动电源开关或短时间拔电池不会重载 CP），装回电池后开机；"
                                        "保持相机处于拍摄模式至少 35 秒（health_delay_sec=25），"
                                        "期间不要关机或重新连接 USB。")
    elif op_name == "stage-rollback":
        report["next_physical_step"] = ("已同步恢复 CP/AVCAM 至原厂基线并锁存单次开机全量回滚："
                                        "请拔下 USB，关闭相机，取出电池并静置至少 60 秒让主板电容彻底放电，"
                                        "装回电池后开机；bootin_shim 将在开机时一次性把 71 个 /usr 文件"
                                        "恢复至 Gate 1 原厂基线并进入 MODE_ROLLED_BACK（保留 6 套自定义创意外观）。")
    elif op_name == "precheck":
        report["next_physical_step"] = "预检完成；先检查证据，再决定是否执行 apply。"
    else:
        report["next_physical_step"] = "检查只读状态和 GuardState 的健康事件。"
    _persist(out, report, raw_result, state_raw)
    print(f"Gate 3 {op_name} 校验通过；证据：{out}。{report['next_physical_step']}")
    return report


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="A7C II Aspect6 Gate 3", allow_abbrev=False)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--live", action="store_true")
    ap.add_argument("--op", choices=VALID_OPS)
    ap.add_argument("--confirm-gate2-passed", action="store_true")
    ap.add_argument("--i-understand-hardware-risks", action="store_true")
    ap.add_argument("--confirm-battery-over-50", action="store_true")
    ap.add_argument("--confirm-firmware")
    ap.add_argument("--output-dir", type=Path)
    ap.add_argument("--poll-timeout", type=float, default=120.0)
    ap.add_argument("--poll-interval", type=float, default=0.5)
    ap.add_argument("--allow-already-applied", "--allow-active-upgrade",
                    action="store_true", dest="allow_already_applied")
    ap.add_argument("--no-wbi-drop", action="store_true")
    ap.add_argument("--cleanup-temps", action="store_true")
    ap.add_argument("--cleanup-only", action="store_true")
    ap.add_argument("--worker-so", type=Path, default=DEFAULT_WORKER_PATH)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_APPLIER_MANIFEST_PATH)
    ap.add_argument("--bootin-shim", type=Path, default=m3hm.BOOTIN_SHIM_PATH)
    ap.add_argument("--afd", type=Path, default=DEFAULT_AFD_PATH)
    ap.add_argument("--ard", type=Path, default=DEFAULT_ARD_PATH)
    ap.add_argument("--forward-ard", type=Path, default=DEFAULT_FORWARD_ARD_PATH)
    ap.add_argument("--universal-dir", type=Path)
    ap.add_argument("--baseline-dir", type=Path)
    ap.add_argument("--profile", choices=("auto", *offline_paths.VALID_PROFILES), default="auto")
    ap.add_argument("--guard-abi", choices=("auto", "v1", "v2"), default="auto")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    universal = args.universal_dir is not None or args.guard_abi == "v2"
    pin = g2._universal_live_pin(args) if args.live and universal else None
    applying = args.live and args.op in ("apply", "stage-apply")
    if applying and (pin is None or args.universal_dir is None or args.guard_abi == "v1"):
        raise RuntimeError("Offline review candidate: pre-Linux recovery has not been verified")
    if args.live and universal and (pin is None or args.cleanup_only):
        raise RuntimeError("Universal Gate 3 is offline only")
    if args.op == "status" and args.cleanup_temps:
        raise ValueError("status is read-only; cleanup is a separate operation")
    if args.cleanup_only and not args.live:
        raise ValueError("--cleanup-only requires --live and all live confirmations")
    _positive_finite(args.poll_interval, "poll_interval")
    kwargs = {"poll_timeout": args.poll_timeout, "universal_dir": args.universal_dir,
              "baseline_dir": args.baseline_dir, "profile": args.profile, "guard_abi": args.guard_abi,
              "worker_so_path": args.worker_so, "manifest_path": args.manifest,
              "bootin_shim_path": args.bootin_shim, "afd_path": args.afd, "ard_path": args.ard,
              "forward_ard_path": args.forward_ard}
    info = validate_gate3_guardrails(**kwargs, op=args.op, output_dir=args.output_dir,
                                     confirm_gate2_passed=args.confirm_gate2_passed,
                                     confirm_battery_over_50=args.confirm_battery_over_50,
                                     confirm_firmware=args.confirm_firmware, require_live_confirmations=args.live)
    if not args.live:
        print("=== Gate 3 Aspect6 dry-run (offline) ===")
        print(f"USB/PMCA Modules Loaded = {any(m.split('.')[0] in ('usb', 'pmca') for m in sys.modules)}")
        print(f"profile={info['resolved_profile']} guard_abi={info['guard_abi']} "
              f"tx_generation={info['tx_generation']}")
        for key, value in info["locks"].items():
            print(f"{key} = {value}")
        print(f"files={info['file_count']}; stages={info['op_stage_budgets_bytes']}; "
              f"total_session_write_bytes={info['total_session_write_bytes']}")
        print(f"worker={info['worker']['sha256']}; afd={info['afd_sha256']}; ard={info['ard_sha256']}")
        return 0
    with Gate3Aspect6Session(
        expected_serial_sha256=pin,
        universal_live_opt_in=bool(
            pin is not None and args.universal_dir is not None and args.guard_abi != "v1"
        ),
    ) as session:
        if args.cleanup_only:
            for path in ("/etc/ld.so.preload", "/tmp/jbusy"):
                if session.read_path(path, missing=True) is not None:
                    raise RuntimeError(f"refusing cleanup while {path} exists")
            status = cleanup_gate3_temps(session)
            out = info["output_dir"]
            out.mkdir(parents=True, exist_ok=True)
            _write_json(out / "a6_cleanup.json", status)
            print(json.dumps(status, ensure_ascii=False))
        else:
            run_gate3_op(session, args.op, info["output_dir"], **kwargs,
                         poll_interval=args.poll_interval, wbi_drop=not args.no_wbi_drop,
                         allow_already_applied=args.allow_already_applied,
                         cleanup_temps=args.cleanup_temps)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
