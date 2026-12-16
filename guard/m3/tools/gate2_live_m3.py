#!/usr/bin/env python3
"""Gate 2 Live M3 Boot-Guard, 64 B Harmless Drill & Uninstall CLI for Sony A7C II (2.01).

Strict Scope & Safety Invariants:
- Scoped exclusively to Gate 2 (M3 Boot-Guard install/status/64 B drill/uninstall).
- ZERO Aspect6 writes, ZERO .afd1 interaction; verifies ASPECT6_LIVE_DEVICE_ENABLED is False
  and aspect6_spec.json live_device_enabled is False before any operation.
- Reuses Gate 1 macOS USB/Senser/Jiritsu helpers with lazy usb/pmca imports inside
  Gate2M3Session.__enter__() only when test doubles are not provided.
- Pins camera identity to ILCE-7CM2 and the active Gate 1 serial digest.
- Dynamically verifies m3_guard_worker.so against m3_build_manifest.json at runtime
  (bytes <= 32768, sha256, dt_needed == [], undef_syms == [], rela_count == 0).
- Enforces M3_TEMP_ALLOWLIST and the 40 KiB v1 or 64 KiB offline v2 staging cap.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import re
import tempfile
from pathlib import Path
import struct
import sys
import time
from typing import Any, Callable

TOOLS_DIR = Path(__file__).resolve().parent
M3_DIR = TOOLS_DIR.parent
GUARD_DIR = M3_DIR.parent
PHASE1_ROOT = GUARD_DIR.parent
ASPECT6_APPLIER_TOOLS_DIR = PHASE1_ROOT / "aspect6/applier/tools"

for _p in (TOOLS_DIR, GUARD_DIR / "tools", GUARD_DIR / "gate1/tools"):
    _ps = str(_p)
    if _ps not in sys.path:
        sys.path.insert(0, _ps)

import ard_tool as at  # noqa: E402
import aspect_transaction as tx  # noqa: E402
import m3_codec as mc  # noqa: E402
import m3_host_manager as m3hm  # noqa: E402

GATE2_SCOPE = "gate2_m3_only"
MAX_WORKER_SO_BYTES = 32768
VALID_OPS: tuple[str, ...] = ("status", "install", "arm-drill", "uninstall")
OP_NAME_TO_CODE: dict[str, int] = {
    "status": mc.M3_OP_STATUS_VERIFY,
    "install": mc.M3_OP_INSTALL_GUARD,
    "arm-drill": mc.M3_OP_ARM_HARMLESS_DRILL,
    "uninstall": mc.M3_OP_UNINSTALL_GUARD,
}

GUARD_STATE_CAMERA_PATH = "/setting/a7c2_guard/state"
GUARD_ROLLBACK_ARD_CAMERA_PATH = "/setting/a7c2_guard/rollback/rollback.ard1"
GUARD_FORWARD_ARD_CAMERA_PATH = "/setting/a7c2_guard/forward.ard1"
GUARD_RESCUE_ONCE_CAMERA_PATH = "/setting/a7c2_guard/rescue_once"
GUARD_SEN_ARMED_CAMERA_PATH = "/setting/a7c2_guard/sen_armed"
SEN_SMODE_CAMERA_PATH = "/setting/sen/smode"
DEFAULT_M3_MANIFEST_PATH = M3_DIR / "build/m3_build_manifest.json"
DEFAULT_ASPECT6_SPEC_PATH = PHASE1_ROOT / "aspect6/config/aspect6_spec.json"

PINNED_EXPECTED_IDENTITY: dict[str, str] = {
    "model": "ILCE-7CM2",
    "serial_sha256": m3hm.PINNED_SERIAL_SHA256,
}

GUARD_MODE_NAMES: dict[int, str] = {
    at.MODE_DISABLED: "MODE_DISABLED",
    at.MODE_SD_BIND: "MODE_SD_BIND",
    at.MODE_FLASH_DELTA: "MODE_FLASH_DELTA",
    at.MODE_ROLLED_BACK: "MODE_ROLLED_BACK",
    at.MODE_RESCUE_FORCE: "MODE_RESCUE_FORCE",
    at.MODE_RECOVERY_REQUIRED: "MODE_RECOVERY_REQUIRED",
}

GUARD_EVENT_NAMES: dict[int, str] = {
    at.EVENT_NONE: "EVENT_NONE",
    at.EVENT_PASS_DISABLED: "EVENT_PASS_DISABLED",
    at.EVENT_FAIL_OPEN: "EVENT_FAIL_OPEN",
    at.EVENT_ARMED_SD_BIND: "EVENT_ARMED_SD_BIND",
    at.EVENT_ARMED_FLASH: "EVENT_ARMED_FLASH",
    at.EVENT_HEALTH_OK: "EVENT_HEALTH_OK",
    at.EVENT_SD_BIND_SKIPPED: "EVENT_SD_BIND_SKIPPED",
    at.EVENT_ROLLED_BACK: "EVENT_ROLLED_BACK",
    at.EVENT_ROLLBACK_FAILED: "EVENT_ROLLBACK_FAILED",
    at.EVENT_FASTBOOT_DOUBLE_CRASH: "EVENT_FASTBOOT_DOUBLE_CRASH",
    at.EVENT_FASTBOOT_RETRY_EXCEEDED: "EVENT_FASTBOOT_RETRY_EXCEEDED",
    at.EVENT_FASTBOOT_RESCUE_TRIGGER: "EVENT_FASTBOOT_RESCUE_TRIGGER",
    at.EVENT_SD_BIND_FAIL_OPEN: "EVENT_SD_BIND_FAIL_OPEN",
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _active_serial_pin() -> str:
    return (os.environ.get("A7C2_PINNED_SERIAL_SHA256") or m3hm.PINNED_SERIAL_SHA256).lower()


def _valid_serial_pin(pin: str) -> bool:
    return pin != "0" * 64 and re.fullmatch(r"[0-9a-f]{64}", pin) is not None


def _universal_live_pin(args: argparse.Namespace) -> str | None:
    pin = _active_serial_pin()
    if (args.i_understand_hardware_risks is True
            and os.environ.get("A7C2_UNLOCK_UNIVERSAL_LIVE") == "1" and _valid_serial_pin(pin)):
        return pin
    return None


def _report_identity(session: Any) -> dict | None:
    identity = getattr(session, "identity", None)
    if identity is None:
        return None
    return {key: identity[key] for key in ("model", "version", "region", "bk4_count") if key in identity}


def _check_empty_or_new_dir(path: Path, label: str) -> Path:
    resolved = Path(path).resolve()
    if resolved.exists():
        if not resolved.is_dir():
            raise ValueError(f"{label} 不是目录: {resolved}")
        if any(resolved.iterdir()):
            raise ValueError(f"{label} 必须不存在或为空目录，以保留历史记录: {resolved}")
    return resolved


def _write_verified(dst: Path, data: bytes) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(dir=dst.parent, delete=False)
    temporary = type(dst)(stream.name)
    try:
        with stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if temporary.read_bytes() != data:
            raise RuntimeError(f"本地证据写入读回校验失败: {dst}")
        os.replace(temporary, dst)
        if os.name != "nt":
            directory_fd = os.open(dst.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def _load_aspect6_host_manager() -> Any:
    applier_str = str(ASPECT6_APPLIER_TOOLS_DIR)
    if applier_str not in sys.path:
        sys.path.insert(0, applier_str)
    import aspect6_host_manager as a6hm

    return a6hm


def __getattr__(name: str) -> Any:
    # The Gate 1 compatibility alias registers usb_transport. Keep module
    # imports independent of the transport until a lock or session is needed.
    if name == "gmt":
        import gate1_macos_transport
        return gate1_macos_transport
    raise AttributeError(name)


def _verify_safety_locks(aspect6_spec_path: Path) -> dict[str, Any]:
    import gate1_macos_transport as gmt

    if gmt.CAMERA_WRITE_ENABLED is not False:
        raise RuntimeError("gate1_macos_transport.CAMERA_WRITE_ENABLED must remain False")
    if m3hm.M3_LIVE_DEVICE_ENABLED is not False:
        raise RuntimeError("m3_host_manager.M3_LIVE_DEVICE_ENABLED must remain False")
    if m3hm.MAX_M3_STAGE_BUDGET_BYTES != 40960:
        raise RuntimeError(
            f"Unexpected MAX_M3_STAGE_BUDGET_BYTES: {m3hm.MAX_M3_STAGE_BUDGET_BYTES}"
        )
    if m3hm.MAX_M3_V2_STAGE_BUDGET_BYTES != 65536:
        raise RuntimeError("Unexpected MAX_M3_V2_STAGE_BUDGET_BYTES")
    if m3hm.DRILL_TARGET_CAMERA_PATH != "/setting/a7c2_guard/drill_target.bin":
        raise RuntimeError(
            f"Unexpected DRILL_TARGET_CAMERA_PATH: {m3hm.DRILL_TARGET_CAMERA_PATH!r}"
        )

    a6hm = _load_aspect6_host_manager()
    if getattr(a6hm, "ASPECT6_LIVE_DEVICE_ENABLED", None) is not False:
        raise RuntimeError(
            "aspect6_host_manager.ASPECT6_LIVE_DEVICE_ENABLED must be False (Gate 2 never enables Aspect6)"
        )

    spec_path = Path(aspect6_spec_path)
    if not spec_path.is_file():
        raise FileNotFoundError(f"找不到 aspect6_spec.json: {spec_path}")
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    if spec.get("live_device_enabled") is not False:
        raise RuntimeError(
            "aspect6_spec.json live_device_enabled must be False (Gate 2 never enables Aspect6)"
        )

    return {
        "camera_write_enabled": gmt.CAMERA_WRITE_ENABLED,
        "m3_host_manager_live_locked": m3hm.M3_LIVE_DEVICE_ENABLED,
        "aspect6_live_device_enabled": a6hm.ASPECT6_LIVE_DEVICE_ENABLED,
        "aspect6_spec_live_device_enabled": spec.get("live_device_enabled"),
        "aspect6_spec_path": str(spec_path),
    }


def _verify_bootin_shim(bootin_shim_path: Path, *, include_bytes: bool = False) -> dict[str, Any]:
    shim_path = Path(bootin_shim_path)
    if not shim_path.is_file():
        raise FileNotFoundError(f"找不到 bootin_shim.elf: {shim_path}")
    with shim_path.open("rb") as source:
        shim_bytes = source.read(m3hm.EXPECTED_BOOTIN_SHIM_SIZE + 1)
    shim_size = len(shim_bytes)
    shim_sha = _sha256_bytes(shim_bytes)
    if (
        shim_size != m3hm.EXPECTED_BOOTIN_SHIM_SIZE
        or shim_sha != m3hm.EXPECTED_BOOTIN_SHIM_SHA256
    ):
        raise ValueError(
            f"bootin_shim.elf 大小或 SHA-256 与固定基线不符: "
            f"({shim_size}, {shim_sha}) != ({m3hm.EXPECTED_BOOTIN_SHIM_SIZE}, {m3hm.EXPECTED_BOOTIN_SHIM_SHA256})"
        )
    return {
        **({"_raw": shim_bytes} if include_bytes else {}),
        "path": str(shim_path),
        "bytes": shim_size,
        "sha256": shim_sha,
    }


def _resolve_guard_abi(guard_abi: str, universal_dir: Path | None) -> str:
    if guard_abi not in ("auto", "v1", "v2"):
        raise ValueError("guard_abi must be auto, v1 or v2")
    if guard_abi == "auto":
        return "v2" if universal_dir is not None else "v1"
    if guard_abi == "v2" and universal_dir is None:
        raise ValueError("--guard-abi v2 requires --universal-dir")
    if guard_abi == "v1" and universal_dir is not None:
        raise ValueError("--universal-dir requires a v2 guard")
    return guard_abi


def _verify_v2_shim(universal_dir: Path, *, include_bytes: bool = False) -> dict[str, Any]:
    root = Path(universal_dir).resolve(strict=True)
    summary_path = root / "universal_build_summary.json"
    manifest_path = root / "guard/aspect_tx_build_manifest.json"
    shim = root / "guard/aspect_tx_shim.elf"
    for path in (summary_path, manifest_path, shim):
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError(f"Invalid universal input: {path.name}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (not isinstance(summary, dict) or summary.get("live_device_enabled") is not False
            or summary.get("status") != "PASS" or summary.get("exit_code") != 0 or summary.get("conflicts") != []
            or not isinstance(manifest, dict)):
        raise ValueError("Invalid offline universal build summary or shim manifest")
    generation = manifest.get("tx_generation")
    if (not isinstance(generation, str) or not re.fullmatch("[0-9a-f]{64}", generation)
            or generation != summary.get("tx_generation")):
        raise ValueError("Universal shim tx_generation mismatch")
    with shim.open("rb") as stream:
        raw = stream.read(32769)
    digest = _sha256_bytes(raw)
    counts = (manifest.get("simd_insn_count"), manifest.get("armv81_plus_insn_count"))
    if (not raw.startswith(b"\x7fELF") or len(raw) > 32768 or manifest.get("elf_bytes") != len(raw)
            or type(manifest.get("elf_bytes")) is not int or digest == m3hm.EXPECTED_BOOTIN_SHIM_SHA256
            or manifest.get("elf_sha256") != digest or summary.get("shim_elf_sha256") != digest
            or any(type(count) is not int or count != 0 for count in counts)
            or summary.get("shim") != manifest):
        raise ValueError("Universal aspect_tx_shim.elf size, digest or instruction audit mismatch")
    return {"path": str(shim), "bytes": len(raw), "sha256": digest, "tx_generation": generation,
            "resolved_profile": summary.get("resolved_profile"),
            "forward_sha256": manifest.get("forward_sha256"), "rollback_sha256": manifest.get("rollback_sha256"),
            **({"_raw": raw} if include_bytes else {})}


def _verify_worker_against_manifest(
    worker_so_path: Path,
    manifest_path: Path,
    *, include_bytes: bool = False,
) -> dict[str, Any]:
    man_path = Path(manifest_path)
    if not man_path.is_file():
        raise FileNotFoundError(f"找不到 M3 构建清单: {man_path}")
    manifest = json.loads(man_path.read_text(encoding="utf-8"))
    so_meta = manifest.get("m3_guard_worker_so")
    if not isinstance(so_meta, dict):
        raise ValueError(f"m3_build_manifest.json 缺少 m3_guard_worker_so: {man_path}")

    man_bytes = so_meta.get("bytes")
    man_sha = so_meta.get("sha256")
    dt_needed = so_meta.get("dt_needed")
    undef_syms = so_meta.get("undef_syms")
    rela_count = so_meta.get("rela_count")

    if not isinstance(man_bytes, int) or man_bytes <= 0 or man_bytes > MAX_WORKER_SO_BYTES:
        raise ValueError(
            f"m3_build_manifest.json 中 worker bytes 异常: {man_bytes!r} (要求 1..{MAX_WORKER_SO_BYTES})"
        )
    if not isinstance(man_sha, str) or len(man_sha) != 64:
        raise ValueError(f"m3_build_manifest.json 中 worker sha256 非法: {man_sha!r}")
    if dt_needed != []:
        raise ValueError(f"m3_guard_worker.so 存在未允许的 DT_NEEDED 依赖: {dt_needed!r}")
    if undef_syms != []:
        raise ValueError(f"m3_guard_worker.so 存在未定义符号 undef_syms: {undef_syms!r}")
    if rela_count != 0:
        raise ValueError(f"m3_guard_worker.so 存在非零重定位 rela_count={rela_count!r}")

    w_path = Path(worker_so_path)
    if not w_path.is_file():
        raise FileNotFoundError(f"找不到 m3_guard_worker.so: {w_path}")
    with w_path.open("rb") as source:
        w_bytes = source.read(MAX_WORKER_SO_BYTES + 1)
    w_size = len(w_bytes)
    w_sha = _sha256_bytes(w_bytes)
    if w_size <= 0 or w_size > MAX_WORKER_SO_BYTES:
        raise ValueError(
            f"m3_guard_worker.so 大小超出门禁 ({w_size} B, 要求 1..{MAX_WORKER_SO_BYTES} B)"
        )
    if w_size != man_bytes or w_sha != man_sha:
        raise ValueError(
            f"m3_guard_worker.so 与 m3_build_manifest.json 不一致: "
            f"disk=({w_size}, {w_sha}) != manifest=({man_bytes}, {man_sha})"
        )

    return {
        "path": str(w_path),
        **({"_raw": w_bytes} if include_bytes else {}),
        "manifest_path": str(man_path),
        "bytes": w_size,
        "sha256": w_sha,
        "dt_needed": dt_needed,
        "undef_syms": undef_syms,
        "rela_count": rela_count,
    }


def _compute_op_stage_budgets(
    worker_so_bytes: int,
    bootin_shim_bytes: int,
    drill_bundle: dict[str, Any],
) -> dict[str, int]:
    return {
        "status": mc.M3_REQ_SIZE + worker_so_bytes,
        "install": bootin_shim_bytes + mc.M3_REQ_SIZE + worker_so_bytes,
        "arm-drill": (
            int(drill_bundle["ard_size"])
            + int(drill_bundle["drill_mut_size"])
            + mc.M3_REQ_SIZE
            + worker_so_bytes
        ),
        "uninstall": mc.M3_REQ_SIZE + worker_so_bytes,
    }


def validate_gate2_guardrails(
    *,
    op: str | None = None,
    confirm_gate2_m3_only: bool = False,
    confirm_battery_over_50: bool = False,
    confirm_firmware: str | None = None,
    output_dir: Path | None = None,
    poll_timeout: float = 30.0,
    worker_so_path: Path = m3hm.M3_WORKER_SO_PATH,
    manifest_path: Path = DEFAULT_M3_MANIFEST_PATH,
    bootin_shim_path: Path = m3hm.BOOTIN_SHIM_PATH,
    aspect6_spec_path: Path = DEFAULT_ASPECT6_SPEC_PATH,
    universal_dir: Path | None = None,
    guard_abi: str = "auto",
    require_live_confirmations: bool = True,
    include_bytes: bool = False,
) -> dict[str, Any]:
    """Validate all Gate 2 safety locks, confirmations, and dynamic manifest/artifact digests."""
    locks = _verify_safety_locks(aspect6_spec_path)
    abi = _resolve_guard_abi(guard_abi, universal_dir)
    if abi == "v2" and op == "arm-drill":
        raise ValueError("v2 aspect_tx_shim does not use v1 64B drill")

    out_dir: Path | None = None
    if require_live_confirmations:
        if not confirm_gate2_m3_only:
            raise ValueError(
                "必须明确传入 --confirm-gate2-m3-only（Gate 2 仅限 M3 Boot-Guard / 64 B 演练 / 卸载，严禁 Aspect6 写入）"
            )
        if not confirm_battery_over_50:
            raise ValueError("必须明确传入 --confirm-battery-over-50 确认使用原厂电池且电量 > 50%")
        if confirm_firmware != "2.01":
            raise ValueError("必须明确传入 --confirm-firmware 2.01（仅支持 A7C II 2.01）")
        if op not in VALID_OPS:
            raise ValueError(f"--op 必须是 {VALID_OPS} 之一，当前为 {op!r}")
        if not math.isfinite(poll_timeout) or poll_timeout <= 0:
            raise ValueError(f"--poll-timeout 必须 > 0，当前为 {poll_timeout}")
        if output_dir is None:
            raise ValueError("--live 模式必须指定 --output-dir")
        out_dir = _check_empty_or_new_dir(Path(output_dir), "--output-dir")
    else:
        if op is not None and op not in VALID_OPS:
            raise ValueError(f"--op 必须是 {VALID_OPS} 之一，当前为 {op!r}")
        if not math.isfinite(poll_timeout) or poll_timeout <= 0:
            raise ValueError(f"--poll-timeout 必须 > 0，当前为 {poll_timeout}")
        if output_dir is not None:
            out_dir = _check_empty_or_new_dir(Path(output_dir), "--output-dir")

    worker_info = _verify_worker_against_manifest(worker_so_path, manifest_path, include_bytes=include_bytes)
    if abi == "v2":
        shim_info = _verify_v2_shim(universal_dir, include_bytes=include_bytes)
        budget = m3hm.MAX_M3_V2_STAGE_BUDGET_BYTES
        base = worker_info["bytes"] + mc.M3_REQ_V2_SIZE
        drill_bundle = None
        op_budgets = {"status": base, "install": base + shim_info["bytes"], "uninstall": base}
    else:
        shim_info = _verify_bootin_shim(bootin_shim_path, include_bytes=include_bytes)
        budget = m3hm.MAX_M3_STAGE_BUDGET_BYTES
        drill_bundle = m3hm.build_harmless_drill_bundle()
        op_budgets = _compute_op_stage_budgets(worker_info["bytes"], shim_info["bytes"], drill_bundle)
    for name, size in op_budgets.items():
        if (op is None or name == op) and size > budget:
            raise ValueError(f"Gate 2 op {name} 暂存预算超限: {size} B > {budget} B")

    return {
        "ok": True,
        "scope": GATE2_SCOPE,
        "guard_abi": abi,
        "tx_generation": shim_info.get("tx_generation"),
        "max_stage_budget_bytes": budget,
        "op": op,
        "output_dir": out_dir,
        "locks": locks,
        "bootin_shim": shim_info,
        "m3_guard_worker": worker_info,
        "op_stage_budgets_bytes": op_budgets,
        "drill_bundle": drill_bundle,
    }


class Gate2M3Session:
    """Gate 2 Sony Senser session for M3 Boot-Guard / 64 B drill / Uninstall only.

    Reuses Gate 1 macOS USB/Senser/Jiritsu primitives and lazily imports usb/pmca
    ONLY inside __enter__() / __exit__() during real USB sessions.
    """

    def __init__(
        self,
        expected_identity: dict[str, Any] | None = None,
        media_released: bool = False,
        *,
        expected_serial_sha256: str | None = None,
        universal_live_opt_in: bool = False,
        _test_channel: Any = None,
        _test_camera: Any = None,
    ):
        import gate1_macos_transport as gmt

        self._transport = gmt
        if gmt.CAMERA_WRITE_ENABLED is not False:
            raise RuntimeError("CAMERA_WRITE_ENABLED must remain False")
        pin = _active_serial_pin()
        if expected_serial_sha256 is not None and (
            not _valid_serial_pin(pin) or expected_serial_sha256 != pin
        ):
            raise ValueError("Expected the active nonzero Gate 1 serial digest")
        if universal_live_opt_in is True:
            if (
                expected_serial_sha256 is None
                or not _valid_serial_pin(expected_serial_sha256)
                or expected_serial_sha256 != pin
                or os.environ.get("A7C2_UNLOCK_UNIVERSAL_LIVE") != "1"
            ):
                raise RuntimeError("Universal Gate 2 is offline only")
            self._universal_live_unlocked = True
        else:
            self._universal_live_unlocked = False
        pinned = dict(PINNED_EXPECTED_IDENTITY, serial_sha256=pin)
        if expected_identity is not None:
            if (
                not _valid_serial_pin(pin)
                or expected_identity.get("model") != pinned["model"]
                or expected_identity.get("serial_sha256") != pinned["serial_sha256"]
            ):
                raise ValueError("Gate 2 expected_identity pinned to a configured model and nonzero serial digest")
        self.expected_identity = pinned
        self.media_released = media_released
        self.healthy = True
        self.staged_bytes_total = 0
        self.dev = None
        self.backend = None
        self.auth = None
        self.channel = _test_channel
        self.camera = _test_camera
        self.identity: dict[str, Any] | None = None
        self._live_usb = False

    def __enter__(self) -> "Gate2M3Session":
        if self.channel is not None or self.camera is not None:
            return self

        m3hm.ensure_live_device_enabled(
            allow_universal_live_opt_in=self._universal_live_unlocked,
            serial_pin=(
                self.expected_identity["serial_sha256"]
                if self._universal_live_unlocked
                else None
            ),
        )
        gmt = self._transport
        import usb.util

        gmt._ensure_vendor_on_path()
        from pmca.usb.driver.generic import GenericUsbDriver
        from pmca.usb.sony import SonySenserAuthDevice, SonySenserCamera

        for attempt in range(1, gmt.SERVICE_ATTEMPTS + 1):
            gmt._cool_down()
            if sys.platform == "darwin" and (attempt > 1 or not self.media_released):
                gmt.unmount_camera()
            dev = gmt._get_usb_device(gmt.PID_MSC)
            try:
                if sys.platform == "darwin":
                    gmt.claim_camera_interface(dev, interface_class=(8, 6, 0x50))
                model = usb.util.get_string(dev, dev.iProduct) if dev.iProduct else None
                if model != gmt.MODEL:
                    raise RuntimeError(f"只支持 {gmt.MODEL}；USB 型号不符 ({model!r})")
                auth = SonySenserAuthDevice(GenericUsbDriver(gmt.Bounded(dev, 20.0)))
                auth.start()
                auth.authenticate()
            finally:
                usb.util.dispose_resources(dev)

            seen: list[str] = []
            self.dev = gmt._wait_for_usb(gmt.PID_SENSER, gmt.SERVICE_WAIT, seen)
            if self.dev is not None:
                break
            if "0336" in seen:
                raise RuntimeError(
                    "服务身份 0336 已出现，但接口无法打开；请保留驱动与 USB 日志，不重新认证。"
                )
            print(
                f"认证后相机未进入服务模式（期间出现的 Sony USB 身份：{'、'.join(seen) or '无'}）。",
                flush=True,
            )
            if attempt == gmt.SERVICE_ATTEMPTS:
                raise RuntimeError(
                    f"服务身份未出现；请确认驱动及连接状态（已尝试 {attempt} 次）"
                )
            if gmt._wait_for_usb(gmt.PID_MSC, 60.0, seen) is None:
                raise RuntimeError(
                    "服务身份未出现，相机也未回到普通 USB；请在相机选择「影像传输（MSC）」后重新连接"
                )
            gmt._service_exit = time.monotonic()

        time.sleep(2.0)
        if sys.platform == "darwin":
            gmt.claim_camera_interface(self.dev)
        self.backend = gmt.Bounded(self.dev, 180.0)
        self.auth = SonySenserAuthDevice(GenericUsbDriver(self.backend))
        authenticated = False
        try:
            self.auth.start()
            self.auth.authenticate()
            authenticated = True
            self.channel = gmt.SonySenserDevice(self.auth.driver)
            self.camera = SonySenserCamera(self.channel)
            self._live_usb = True
            snapshot = self.get_backup_preset(preset=True)
            self.identity = gmt.parse_bk4_identity(snapshot, model=gmt.MODEL)
            if (
                self.identity["model"] != self.expected_identity["model"]
                or self.identity["serial_sha256"] != self.expected_identity["serial_sha256"]
            ):
                raise RuntimeError("当前机身与 Gate 2 固定机身摘要不符")
        except BaseException:
            try:
                if authenticated and self.healthy and self.auth is not None:
                    self.auth.stop()
                    gmt._service_exit = time.monotonic()
            finally:
                usb.util.dispose_resources(self.dev)
            raise
        return self

    def __exit__(self, *args: Any) -> None:
        if not self._live_usb:
            return
        gmt = self._transport
        import usb.util

        stopped = False
        try:
            if self.healthy and self.auth is not None:
                self.auth.stop()
                stopped = True
        finally:
            if self.dev is not None:
                usb.util.dispose_resources(self.dev)

        if stopped and sys.platform == "darwin":
            import usb.core

            gmt.wait_normal_return(
                lambda: usb.core.find(
                    idVendor=gmt.SONY_VENDOR_ID,
                    idProduct=gmt.PID_MSC,
                    backend=gmt.get_libusb_backend(),
                )
            )
        if stopped:
            gmt._service_exit = time.monotonic()

    def call(self, method: Callable[..., Any], *args: Any) -> Any:
        if not self.healthy:
            raise RuntimeError("会话状态未知，已停止后续命令")
        if self.backend is not None:
            self.backend.reset()
        try:
            return method(*args)
        except BaseException:
            self.healthy = False
            raise

    def get_backup_preset(self, preset: bool = True) -> bytes:
        """Read-only BK4 preset (fromMemory=True) or saved (fromMemory=False) dump."""
        if self.camera is None:
            raise RuntimeError("Senser camera channel not initialized")
        return self.call(self.camera.getBackupPresetData, bool(preset))

    def _jiritsu(self, cmd: int, data: bytes = b"", missing: bool = False) -> bytes | None:
        if cmd not in (15, 16, 17, 18):
            raise ValueError(f"不允许的 Jiritsu 命令: {cmd}")
        if self.channel is None:
            raise RuntimeError("Senser channel not initialized")
        response, out = self.call(
            self.channel.sendSenserPacket,
            0x40,
            struct.pack("<HH", 0x1001, cmd) + data,
        )
        if response or len(out) < 4:
            raise RuntimeError(f"Jiritsu 响应格式错误: response={response}, len={len(out)}")
        status = struct.unpack_from("<I", out, 0)[0]
        if missing and status == self._transport.JIRITSU_ERR_NOT_FOUND:
            return None
        if status != 0:
            raise RuntimeError(f"Jiritsu 错误状态 0x{status:08x}")
        return out[4:]

    def _select_jiritsu(self, jiritsu_path: str) -> None:
        if not jiritsu_path.startswith("/tmp/jiritsu/") or "\x00" in jiritsu_path:
            raise ValueError(f"非法 Jiritsu 路径: {jiritsu_path!r}")
        encoded = jiritsu_path.encode("ascii")
        if len(encoded) > 510:
            raise ValueError(f"Jiritsu 路径过长: {len(encoded)}")
        self._jiritsu(15, b"\x00" + encoded + b"\x00")

    def read_path(self, camera_path: str, missing: bool = False) -> bytes | None:
        """Read an arbitrary camera path via Jiritsu cmd 15 + cmd 17 (read-only)."""
        jiritsu_path = self._transport.validate_camera_read_path(camera_path)
        self._select_jiritsu(jiritsu_path)
        return self._jiritsu(17, b"\x00\xff\x00", missing=missing)

    def stage_m3_temp(self, name: str, data: bytes, *,
                      max_stage_budget_bytes: int = m3hm.MAX_M3_STAGE_BUDGET_BYTES) -> None:
        """Stage an allowlisted M3 temporary file inside /tmp/jiritsu/ with safety gates."""
        if name not in mc.M3_TEMP_ALLOWLIST:
            raise ValueError(f"禁止写入非白名单 M3 临时文件: {name!r}")
        if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
            raise ValueError("M3 临时文件数据必须为非空字节串")
        payload = bytes(data)
        if max_stage_budget_bytes not in (m3hm.MAX_M3_STAGE_BUDGET_BYTES, m3hm.MAX_M3_V2_STAGE_BUDGET_BYTES):
            raise ValueError("Invalid M3 staging budget")
        if (
            self._live_usb
            and max_stage_budget_bytes != m3hm.MAX_M3_STAGE_BUDGET_BYTES
            and not (
                self._universal_live_unlocked is True
                and os.environ.get("A7C2_UNLOCK_UNIVERSAL_LIVE") == "1"
            )
        ):
            raise RuntimeError("Universal Gate 2 is offline only")
        if self.staged_bytes_total + len(payload) > max_stage_budget_bytes:
            raise RuntimeError(
                f"M3 临时写入预算超限 ({self.staged_bytes_total + len(payload)} > {max_stage_budget_bytes})"
            )

        if self.read_path("/etc/ld.so.preload", missing=True) is not None:
            raise RuntimeError("检测到 /etc/ld.so.preload 存在，拒绝执行 M3 写入")
        if self.read_path("/tmp/jbusy", missing=True) is not None:
            raise RuntimeError("检测到 /tmp/jbusy 存在，拒绝执行 M3 写入")
        target = f"/tmp/jiritsu/{name}"
        if self.read_path(target, missing=True) is not None:
            raise RuntimeError(f"目标 M3 临时文件已存在，请先清理或核查: {target}")

        self.staged_bytes_total += len(payload)
        self._select_jiritsu(target)
        self._jiritsu(16, b"\x00\xff\x00" + payload)

    def delete_m3_temp(self, name: str) -> None:
        """Delete an allowlisted M3 temporary file inside /tmp/jiritsu/."""
        if name not in mc.M3_TEMP_ALLOWLIST:
            raise ValueError(f"禁止删除非白名单 M3 临时文件: {name!r}")
        self._select_jiritsu(f"/tmp/jiritsu/{name}")
        self._jiritsu(18, b"\x00\xff")


def _decode_guard_state(raw: bytes | None, tx_generation: str | None = None) -> dict[str, Any]:
    if raw is None:
        return {
            "present": False,
            "bytes": 0,
            "sha256": None,
            "decoded": None,
            "decode_error": None,
        }
    info: dict[str, Any] = {
        "present": True,
        "bytes": len(raw),
        "sha256": _sha256_bytes(raw),
        "decoded": None,
        "decode_error": None,
    }
    try:
        if tx_generation is not None:
            if len(raw) != tx.STATE.size or not raw.startswith(tx.STATE_MAGIC):
                raise ValueError("Expected 68 B A6TXS002 guard state")
            state = tx.decode_state(raw, tx_generation)
            info["decoded"] = {**state, "magic": tx.STATE_MAGIC.decode("ascii"), "version": 2,
                               "mode_name": GUARD_MODE_NAMES[state["mode"]]}
            return info
        st = at.GuardState.from_bytes(raw)
        info["decoded"] = {
            "magic": at.GUARD_STATE_MAGIC.decode("ascii"),
            "version": st.version,
            "mode": st.mode,
            "mode_name": GUARD_MODE_NAMES.get(st.mode, f"UNKNOWN_{st.mode}"),
            "boot_pending": st.boot_pending,
            "rollback_attempts": st.rollback_attempts,
            "max_rollback_retry": st.max_rollback_retry,
            "flags": st.flags,
            "health_delay_sec": st.health_delay_sec,
            "last_event": st.last_event,
            "last_event_name": GUARD_EVENT_NAMES.get(st.last_event, f"UNKNOWN_{st.last_event}"),
            "last_errno": st.last_errno,
            "boot_count": st.boot_count,
            "reserved": list(st.reserved),
        }
    except Exception as exc:  # noqa: BLE001
        info["decode_error"] = str(exc)
    return info


def _classify_drill_target(raw: bytes | None) -> dict[str, Any]:
    if raw is None:
        return {
            "present": False,
            "bytes": 0,
            "sha256": None,
            "classification": "absent",
        }
    sha = _sha256_bytes(raw)
    if raw == m3hm.DRILL_ORIG_BYTES:
        classification = "orig_41b"
    elif raw == m3hm.DRILL_MUT_BYTES:
        classification = "mutated_64b"
    else:
        classification = "other"
    return {
        "present": True,
        "bytes": len(raw),
        "sha256": sha,
        "classification": classification,
    }


def _assert_post_op_invariants(
    op_name: str,
    effective_flags: int,
    op_out: dict[str, Any],
    post_state_info: dict[str, Any],
    post_drill_info: dict[str, Any],
    *,
    post_rollback_info: dict[str, Any] | None = None,
    post_rescue_info: dict[str, Any] | None = None,
    post_sen_armed_info: dict[str, Any] | None = None,
    post_sen_smode_info: dict[str, Any] | None = None,
    v2_shim: dict[str, Any] | None = None,
) -> None:
    res = op_out["result"]

    for key in (
        "self_unlinked",
        "euid_zero",
        "detached_child",
        "preload_absent",
        "jbusy_absent",
        "usr_ro_verified",
        "nonce_verified",
    ):
        if res.get(key) is not True:
            raise RuntimeError(f"Gate 2 {op_name} 安全断言失败: {key}={res.get(key)!r}")

    if res.get("status_rc") != 0 or res.get("step_failed") != 0:
        raise RuntimeError(
            f"Gate 2 {op_name} 返回异常状态: status_rc={res.get('status_rc')}, step_failed={res.get('step_failed')}"
        )

    if effective_flags & mc.M3_REQ_FLAG_WBI_DROP:
        if res.get("wbi_dropped") is not True:
            raise RuntimeError(f"Gate 2 {op_name} 要求丢弃 WBI 快照但 wbi_dropped={res.get('wbi_dropped')!r}")
        if res.get("wbi_mode_after") != "0":
            raise RuntimeError(
                f"Gate 2 {op_name} WBI 丢弃后 wbi_mode_after 必须为 '0'，实际为 {res.get('wbi_mode_after')!r}"
            )

    budget = m3hm.MAX_M3_V2_STAGE_BUDGET_BYTES if v2_shim else m3hm.MAX_M3_STAGE_BUDGET_BYTES
    if op_out["staged_bytes_total"] > budget:
        raise RuntimeError(
            f"Gate 2 {op_name} 暂存超出预算: {op_out['staged_bytes_total']} > {budget}"
        )

    # Cross-check raw /setting/a7c2_guard readbacks with worker flags
    if bool(res.get("guard_state_present")) != post_state_info["present"]:
        raise RuntimeError(
            f"Gate 2 {op_name} guard_state_present 与读回不一致: "
            f"worker={res.get('guard_state_present')}, readback={post_state_info['present']}"
        )
    if post_state_info["present"] and post_state_info["decoded"] is None:
        raise RuntimeError(
            f"Gate 2 {op_name} /setting/a7c2_guard/state 解码失败: {post_state_info['decode_error']}"
        )

    if bool(res.get("drill_target_present")) != post_drill_info["present"]:
        raise RuntimeError(
            f"Gate 2 {op_name} drill_target_present 与读回不一致: "
            f"worker={res.get('drill_target_present')}, readback={post_drill_info['present']}"
        )
    if post_drill_info["present"] and res.get("drill_target_sha256") != post_drill_info["sha256"]:
        raise RuntimeError(
            f"Gate 2 {op_name} drill_target SHA-256 与读回不一致: "
            f"worker={res.get('drill_target_sha256')}, readback={post_drill_info['sha256']}"
        )

    decoded = post_state_info["decoded"]
    if v2_shim and op_name in ("status", "install"):
        stock = (res["bootin_sha256"] == m3hm.STOCK_BOOTIN_SHA256 and
                 not res["bootin_real_present"] and not post_state_info["present"])
        installed = (res["bootin_sha256"] == v2_shim["sha256"] and res["bootin_real_present"]
                     and res["bootin_real_sha256"] == m3hm.STOCK_BOOTIN_SHA256 and decoded is not None
                     and decoded.get("generation") == v2_shim["tx_generation"])
        if op_name == "install":
            expected = tx.state_bytes(v2_shim["tx_generation"], tx.ROLLED_BACK)
            if not installed or post_state_info["sha256"] != _sha256_bytes(expected):
                raise RuntimeError("Gate 2 v2 install did not produce an inactive rolled_back guard")
        elif not (stock or installed):
            raise RuntimeError("Gate 2 v2 status found inconsistent boot images or guard state")
    elif op_name == "install":
        if res.get("bootin_sha256") != m3hm.EXPECTED_BOOTIN_SHIM_SHA256:
            raise RuntimeError(
                f"install 后 bootin.elf SHA-256 不符: {res.get('bootin_sha256')} != {m3hm.EXPECTED_BOOTIN_SHIM_SHA256}"
            )
        if res.get("bootin_real_present") is not True:
            raise RuntimeError("install 后 /usr/bin/bootin.real.elf 不存在")
        if res.get("bootin_real_sha256") != m3hm.STOCK_BOOTIN_SHA256:
            raise RuntimeError(
                f"install 后 bootin.real.elf SHA-256 与原厂不符: {res.get('bootin_real_sha256')} != {m3hm.STOCK_BOOTIN_SHA256}"
            )
        if not decoded or decoded["mode"] != at.MODE_DISABLED or decoded["boot_pending"] != 0:
            raise RuntimeError(
                f"install 后 GuardState 必须为 MODE_DISABLED / boot_pending=0，实际为 {decoded!r}"
            )
    elif op_name == "arm-drill":
        if res.get("bootin_sha256") != m3hm.EXPECTED_BOOTIN_SHIM_SHA256:
            raise RuntimeError(
                f"arm-drill 后 bootin.elf SHA-256 不符: {res.get('bootin_sha256')} != {m3hm.EXPECTED_BOOTIN_SHIM_SHA256}"
            )
        if res.get("bootin_real_present") is not True:
            raise RuntimeError("arm-drill 后 /usr/bin/bootin.real.elf 不存在")
        if res.get("bootin_real_sha256") != m3hm.STOCK_BOOTIN_SHA256:
            raise RuntimeError(
                f"arm-drill 后 bootin.real.elf SHA-256 与原厂不符: {res.get('bootin_real_sha256')} != {m3hm.STOCK_BOOTIN_SHA256}"
            )
        if post_drill_info["classification"] != "mutated_64b":
            raise RuntimeError(
                f"arm-drill 后 drill_target.bin 必须匹配 64 B 变异载荷，实际为 {post_drill_info!r}"
            )
        if not decoded or decoded["mode"] != at.MODE_FLASH_DELTA or decoded["boot_pending"] != 1:
            raise RuntimeError(
                f"arm-drill 后 GuardState 必须为 MODE_FLASH_DELTA / boot_pending=1，实际为 {decoded!r}"
            )
    elif op_name == "uninstall":
        if res.get("bootin_real_present") is not False:
            raise RuntimeError("uninstall 后 /usr/bin/bootin.real.elf 仍然存在")
        if res.get("guard_state_present") is not False or post_state_info["present"]:
            raise RuntimeError("uninstall 后 /setting/a7c2_guard/state 仍然存在")
        if res.get("drill_target_present") is not False or post_drill_info["present"]:
            raise RuntimeError("uninstall 后 /setting/a7c2_guard/drill_target.bin 仍然存在")
        if post_rollback_info is not None and post_rollback_info.get("present"):
            raise RuntimeError("uninstall 后 /setting/a7c2_guard/rollback/rollback.ard1 仍然存在")
        if post_rescue_info is not None and post_rescue_info.get("present"):
            raise RuntimeError("uninstall 后 /setting/a7c2_guard/rescue_once 仍然存在")
        if post_sen_armed_info is not None and post_sen_armed_info.get("present"):
            raise RuntimeError("uninstall 后 /setting/a7c2_guard/sen_armed 仍然存在")
        if post_sen_smode_info is not None and post_sen_smode_info.get("present"):
            raise RuntimeError("uninstall 后 /setting/sen/smode 仍然存在")
        if res.get("bootin_sha256") != m3hm.STOCK_BOOTIN_SHA256:
            raise RuntimeError(
                f"uninstall 后 bootin.elf 未恢复原厂 SHA-256: {res.get('bootin_sha256')} != {m3hm.STOCK_BOOTIN_SHA256}"
            )


def _requires_recovery(decoded: dict[str, Any]) -> bool:
    if decoded.get("version") == 2:
        return decoded["phase"] != "rolled_back"
    return decoded["mode"] == at.MODE_RECOVERY_REQUIRED or (
        decoded["mode"] == at.MODE_ROLLED_BACK and decoded["last_event"] in (
            at.EVENT_ROLLBACK_FAILED, at.EVENT_FASTBOOT_DOUBLE_CRASH,
            at.EVENT_FASTBOOT_RETRY_EXCEEDED, at.EVENT_FASTBOOT_RESCUE_TRIGGER,
        )
    )


def _v2_next_step(instruction: str) -> str:
    message = "仅限离线模拟，未验证实机启动或恢复。" + instruction
    if sys.platform == "win32":
        from gate1_macos_transport import WINDOWS_POWER_CYCLE_NOTE

        message += WINDOWS_POWER_CYCLE_NOTE
    return message


def _build_next_step_guidance(
    op_name: str,
    post_state_info: dict[str, Any],
    post_drill_info: dict[str, Any],
    res: dict[str, Any],
) -> str:
    decoded = post_state_info.get("decoded")
    if op_name == "install":
        return (
            "下一步物理冷启验证 #1（测试 bootin_shim.elf MODE_DISABLED 透传正常开机）："
            "1) 断开 USB 线；"
            "2) 关机并拔出电池等待 5–10 秒；"
            "3) 装回电池开机确认菜单/拍摄正常（此态零写盘，磁盘 boot_count 保持 0）；"
            "4) 重新接入 USB MSC 后，使用新的 --output-dir 执行 `--live --op status` 复查，再执行 `--live --op arm-drill`。"
        )
    if op_name == "arm-drill":
        return (
            "下一步物理冷启验证 #2（触发 bootin_shim.elf 自动将 64 B -> 41 B 自救回退）："
            "1) 断开 USB 线；"
            "2) 关闭相机电源开关并拔出电池等待 5–10 秒（确保彻底冷重启）；"
            "3) 装回电池开机进入正常拍摄界面（保持亮屏等待 >= 3s）；"
            "4) 重新接入 USB 并选择「影像传输（MSC）」，使用新 --output-dir 执行 `--live --op status` 复核回退结果（应为 MODE_ROLLED_BACK, boot_pending=0, boot_count=1, drill_target=41 B）。"
        )
    if op_name == "uninstall":
        return (
            "下一步物理冷启验证 #3（确认彻底还原原厂启动链）："
            "1) 断开 USB 线并拔电池冷启 5–10 秒，确认正常开机拍摄；"
            "2) 重新接入 USB MSC 后，使用新的 --output-dir 执行一次 `--live --op status` 最终复核"
            "原厂 bootin.elf（dab3ce4b...）与 /setting/a7c2_guard 清理状态，确认无误后即可结束 Gate 2。"
        )

    # op_name == "status"
    if decoded and _requires_recovery(decoded):
        return "回退状态未确认，卸载已锁定。请保留状态记录、回退包及同机备份，核对目标文件的 SHA-256。"
    stock_ok = res.get("bootin_sha256") == m3hm.STOCK_BOOTIN_SHA256
    shim_ok = res.get("bootin_sha256") == m3hm.EXPECTED_BOOTIN_SHIM_SHA256
    if not res.get("bootin_real_present") and not post_state_info["present"]:
        if stock_ok:
            return (
                "当前为原厂未安装 Boot-Guard 状态（bootin.elf=原厂 dab3ce4b...，/setting/a7c2_guard 不存在）。"
                "下一步：若准备开始 Gate 2 演练，请执行 `--live --op install`；若已完成卸载验证，可结束 Gate 2。"
            )
        return (
            f"异常告警：bootin.real.elf 与 GuardState 不存在，但 /usr/bin/bootin.elf SHA-256 ({res.get('bootin_sha256')}) "
            f"与原厂 ({m3hm.STOCK_BOOTIN_SHA256}) 不符！请立即中止并保存证据排查。"
        )
    if decoded and decoded["mode"] == at.MODE_DISABLED and decoded["boot_pending"] == 0 and shim_ok:
        return (
            f"当前 Boot-Guard 已安装且处于 MODE_DISABLED（boot_pending=0, boot_count={decoded['boot_count']}；透传零写盘，冷启后 boot_count=0 属预期）。"
            "下一步：若尚未执行冷启 #1 请先拔电池冷启验证；已验证开机正常后，请执行 `--live --op arm-drill` 进行 64 B 自救演练。"
        )
    if decoded and decoded["mode"] == at.MODE_FLASH_DELTA and decoded["boot_pending"] == 1:
        return (
            "当前 Boot-Guard 已武装（MODE_FLASH_DELTA, boot_pending=1）。"
            "请先断开 USB、关机拔电池 5–10 秒冷重启后重新连接，再执行 `--live --op status`。"
        )
    if (
        decoded
        and decoded["mode"] == at.MODE_ROLLED_BACK
        and decoded["last_event"] == at.EVENT_ROLLED_BACK
        and decoded["boot_pending"] == 0
        and post_drill_info["classification"] == "orig_41b"
    ):
        return (
            f"冷启动自动回退验证通过（MODE_ROLLED_BACK, boot_pending=0, boot_count={decoded['boot_count']}, drill_target.bin 已精确还原为 41 B 原值）。"
            "下一步：使用新的 --output-dir 执行 `--live --op uninstall` 卸载 Boot-Guard 并清理演练文件。"
        )
    return (
        "状态巡检完成，请核对输出目录中的 guard_state_readback.json 与 m3_result.json；"
        "如需恢复原厂，请执行 `--live --op uninstall`。"
    )


def _render_gate2_markdown(
    base_md: str,
    op_name: str,
    post_state_info: dict[str, Any],
    post_drill_info: dict[str, Any],
    next_step: str,
) -> str:
    decoded = post_state_info.get("decoded")
    lines = [
        base_md.rstrip(),
        "",
        "## Gate 2 `/setting/a7c2_guard` Readback Verification",
        f"- **CLI Op**: `{op_name}`",
        f"- **`/setting/a7c2_guard/state` Present**: `{post_state_info['present']}` (`{post_state_info['bytes']}` B, `sha256={post_state_info['sha256']}`)",
    ]
    if decoded and decoded.get("version") == 2:
        lines.extend([f"  - phase: {decoded['phase']}, pending={decoded['boot_pending']}",
                      f"  - generation: {decoded['generation']}, attempts={decoded['attempts']}"])
    elif decoded is not None:
        lines.extend(
            [
                f"  - `mode`: `{decoded['mode']}` (`{decoded['mode_name']}`)",
                f"  - `boot_pending`: `{decoded['boot_pending']}`",
                f"  - `rollback_attempts`: `{decoded['rollback_attempts']}` / `max={decoded['max_rollback_retry']}`",
                f"  - `flags`: `0x{decoded['flags']:x}`, `health_delay_sec={decoded['health_delay_sec']}`",
                f"  - `last_event`: `{decoded['last_event']}` (`{decoded['last_event_name']}`), `last_errno={decoded['last_errno']}`",
                f"  - `boot_count`: `{decoded['boot_count']}`",
            ]
        )
    lines.extend(
        [
            f"- **`/setting/a7c2_guard/drill_target.bin` Present**: `{post_drill_info['present']}` "
            f"(`{post_drill_info['bytes']}` B, `sha256={post_drill_info['sha256']}`, `classification={post_drill_info['classification']}`)",
            "",
            "## Next Physical Step",
            f"- {next_step}",
        ]
    )
    return "\n".join(lines) + "\n"


def _print_chinese_summary(
    op_name: str,
    res: dict[str, Any],
    staged_bytes_total: int,
    post_state_info: dict[str, Any],
    post_drill_info: dict[str, Any],
    out_dir: Path,
    next_step: str,
    budget: int = m3hm.MAX_M3_STAGE_BUDGET_BYTES,
) -> None:
    decoded = post_state_info.get("decoded")
    mode_desc = "absent"
    if decoded:
        details = (f"phase={decoded['phase']}" if "phase" in decoded else
                   f"event={decoded['last_event_name']}, boot_count={decoded['boot_count']}")
        mode_desc = f"{decoded['mode_name']} (pending={decoded['boot_pending']}, {details})"
    print(f"=== Gate 2 M3 执行摘要 ({op_name} / {res['op_name']}) ===", flush=True)
    print(
        f"  安全门禁: self_unlinked={res['self_unlinked']}, euid_zero={res['euid_zero']}, "
        f"preload_absent={res['preload_absent']}, jbusy_absent={res['jbusy_absent']}, "
        f"usr_ro={res['usr_ro_verified']}, wbi_dropped={res['wbi_dropped']}",
        flush=True,
    )
    print(
        f"  暂存预算: {staged_bytes_total} / {budget} B",
        flush=True,
    )
    print(
        f"  bootin.elf: {res['bootin_size']} B ({res['bootin_sha256'][:16]}...), "
        f"bootin.real.elf: present={res['bootin_real_present']} ({res['bootin_real_sha256'][:16]}...)",
        flush=True,
    )
    print(f"  GuardState: {mode_desc}", flush=True)
    print(
        f"  drill_target.bin: present={post_drill_info['present']}, "
        f"bytes={post_drill_info['bytes']}, class={post_drill_info['classification']}",
        flush=True,
    )
    print(f"  证据目录: {out_dir}", flush=True)
    print(f"  {next_step}", flush=True)


def _presence_info(raw: bytes | None) -> dict[str, Any]:
    if raw is None:
        return {"present": False, "bytes": 0, "sha256": None}
    return {"present": True, "bytes": len(raw), "sha256": _sha256_bytes(raw)}


def run_gate2_op(
    session: Any,
    op_name: str,
    output_dir: Path,
    *,
    worker_so_path: Path = m3hm.M3_WORKER_SO_PATH,
    manifest_path: Path = DEFAULT_M3_MANIFEST_PATH,
    bootin_shim_path: Path = m3hm.BOOTIN_SHIM_PATH,
    aspect6_spec_path: Path = DEFAULT_ASPECT6_SPEC_PATH,
    universal_dir: Path | None = None,
    guard_abi: str = "auto",
    flags: int | None = None,
    poll_timeout: float = 30.0,
    poll_interval: float = 0.25,
    wbi_drop: bool = True,
) -> dict[str, Any]:
    """Execute one Gate 2 M3 operation, persist forensic evidence first, assert invariants, and return."""
    if op_name not in OP_NAME_TO_CODE:
        raise ValueError(f"不支持的 Gate 2 操作: {op_name!r}，允许值为 {VALID_OPS}")

    out_root = _check_empty_or_new_dir(Path(output_dir), "output_dir")
    verified = validate_gate2_guardrails(
        include_bytes=True,
        op=op_name,
        output_dir=out_root,
        poll_timeout=poll_timeout,
        worker_so_path=worker_so_path,
        manifest_path=manifest_path,
        bootin_shim_path=bootin_shim_path,
        aspect6_spec_path=aspect6_spec_path,
        universal_dir=universal_dir,
        guard_abi=guard_abi,
        require_live_confirmations=False,
    )

    generation = verified["tx_generation"]
    if generation and getattr(session, "_live_usb", False) and not (
        getattr(session, "_universal_live_unlocked", False) is True
        and os.environ.get("A7C2_UNLOCK_UNIVERSAL_LIVE") == "1"
    ):
        raise RuntimeError("Universal Gate 2 is offline only")
    op_code = OP_NAME_TO_CODE[op_name]
    if flags is not None:
        effective_flags = int(flags)
    elif op_name == "status":
        effective_flags = 0
    else:
        effective_flags = mc.M3_REQ_FLAG_WBI_DROP if wbi_drop else 0

    pre_state_raw = session.read_path(GUARD_STATE_CAMERA_PATH, missing=True)
    pre_drill_raw = session.read_path(m3hm.DRILL_TARGET_CAMERA_PATH, missing=True)
    pre_sen_armed_raw = (
        session.read_path(GUARD_SEN_ARMED_CAMERA_PATH, missing=True)
        if op_name == "uninstall"
        else None
    )
    pre_state_info = _decode_guard_state(pre_state_raw, generation)
    pre_drill_info = _classify_drill_target(pre_drill_raw)
    pre_sen_armed_info = _presence_info(pre_sen_armed_raw)

    pre_dec = pre_state_info["decoded"]
    transaction_paths = []
    if pre_dec is None:
        candidates = (
            GUARD_STATE_CAMERA_PATH + ".tmp", GUARD_RESCUE_ONCE_CAMERA_PATH, GUARD_SEN_ARMED_CAMERA_PATH,
            m3hm.DRILL_TARGET_CAMERA_PATH, m3hm.DRILL_TARGET_CAMERA_PATH + ".tmp",
            GUARD_ROLLBACK_ARD_CAMERA_PATH, GUARD_ROLLBACK_ARD_CAMERA_PATH + ".tmp",
            GUARD_FORWARD_ARD_CAMERA_PATH, GUARD_FORWARD_ARD_CAMERA_PATH + ".tmp",
        )
        transaction_paths = [p for p in candidates if session.read_path(p, missing=True) is not None]
    elif generation and op_name != "status":
        transaction_paths = [path for path in (GUARD_FORWARD_ARD_CAMERA_PATH, GUARD_FORWARD_ARD_CAMERA_PATH + ".tmp")
                             if session.read_path(path, missing=True) is not None]
    invalid_state = pre_state_info["present"] and pre_dec is None
    busy = pre_dec is not None and (
        pre_dec["boot_pending"] != 0 or pre_dec.get("flags", 0) & at.FLAG_PENDING_FORWARD
        or pre_dec["mode"] not in (at.MODE_DISABLED, at.MODE_ROLLED_BACK)
        or _requires_recovery(pre_dec)
    )
    if invalid_state or transaction_paths or (op_name != "status" and busy):
        out_root.mkdir(parents=True, exist_ok=True)
        if pre_state_raw is not None:
            _write_verified(out_root / "pre_state.bin", pre_state_raw)
        _write_verified(
            out_root / "guard_state_readback.json",
            (
                json.dumps(
                    {
                        "schema_version": 1,
                        "op_name": op_name,
                        "op": op_code,
                        "aborted_precheck": True,
                        "before": {
                            "guard_state": pre_state_info,
                            "drill_target": pre_drill_info,
                            "transaction_paths": transaction_paths,
                        },
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8"),
        )
        raise RuntimeError(
            f"Gate 2 {op_name} 前置拦截：/setting/a7c2_guard/state 及事务文件未证实为空闲态 "
            f"(decoded={pre_dec!r}, decode_error={pre_state_info.get('decode_error')!r})，拒绝下发写操作"
        )

    try:
        op_out = m3hm.run_m3_session_op(
            session,
            op_code,
            worker_so_bytes=verified["m3_guard_worker"]["_raw"],
            bootin_shim_bytes=verified["bootin_shim"]["_raw"],
            tx_generation=generation,
            expected_shim_sha256=verified["bootin_shim"]["sha256"],
            flags=effective_flags,
            poll_timeout=poll_timeout,
            poll_interval=poll_interval,
            raise_on_worker_error=False,
        )
    except BaseException as op_exc:
        raw_err_bytes = getattr(op_exc, "raw_result_bytes", None)
        if isinstance(raw_err_bytes, (bytes, bytearray)) and raw_err_bytes:
            out_root.mkdir(parents=True, exist_ok=True)
            _write_verified(out_root / "raw_m3_result.bin", bytes(raw_err_bytes))
            _write_verified(out_root / "m3_result.json", json.dumps({
                "ok": False, "op_name": op_name, "error": str(op_exc),
                "operation_result": getattr(op_exc, "operation_result", None)
            }, ensure_ascii=False).encode())
        raise

    written_files: list[str] = []
    out_root.mkdir(parents=True, exist_ok=True)
    raw_res_bytes = op_out.get("raw_result_bytes")
    if isinstance(raw_res_bytes, (bytes, bytearray)) and raw_res_bytes:
        _write_verified(out_root / "raw_m3_result.bin", bytes(raw_res_bytes))
        written_files.append("raw_m3_result.bin")

    if not getattr(session, "healthy", True):
        _write_verified(out_root / "m3_result.json", b'{"ok":false,"readback":"unavailable"}\n')
        raise RuntimeError("Independent post-operation readback unavailable")
    _write_verified(out_root / "m3_result.json", json.dumps({
        "ok": False, "op_name": op_name, "readback": "pending",
    }).encode())
    post_state_raw = session.read_path(GUARD_STATE_CAMERA_PATH, missing=True)
    post_drill_raw = session.read_path(m3hm.DRILL_TARGET_CAMERA_PATH, missing=True)
    post_rollback_raw = session.read_path(GUARD_ROLLBACK_ARD_CAMERA_PATH, missing=True)
    post_rescue_raw = session.read_path(GUARD_RESCUE_ONCE_CAMERA_PATH, missing=True)
    post_forward_raw = session.read_path(GUARD_FORWARD_ARD_CAMERA_PATH, missing=True) if op_name == "uninstall" else None
    post_forward_tmp_raw = session.read_path(GUARD_FORWARD_ARD_CAMERA_PATH + ".tmp", missing=True) if op_name == "uninstall" else None
    post_sen_armed_raw = (
        session.read_path(GUARD_SEN_ARMED_CAMERA_PATH, missing=True)
        if op_name == "uninstall"
        else None
    )
    post_sen_smode_raw = (
        session.read_path(SEN_SMODE_CAMERA_PATH, missing=True)
        if (op_name == "uninstall" and pre_sen_armed_info["present"])
        else None
    )
    bootin = _presence_info(session.read_path("/usr/bin/bootin.elf", missing=True))
    bootin_real = _presence_info(session.read_path("/usr/bin/bootin.real.elf", missing=True))

    post_state_info = _decode_guard_state(post_state_raw, generation)
    post_drill_info = _classify_drill_target(post_drill_raw)
    post_rollback_info = _presence_info(post_rollback_raw)
    post_rescue_info = _presence_info(post_rescue_raw)
    post_sen_armed_info = _presence_info(post_sen_armed_raw) if op_name == "uninstall" else None
    post_sen_smode_info = (
        _presence_info(post_sen_smode_raw)
        if (op_name == "uninstall" and pre_sen_armed_info["present"])
        else None
    )

    res = op_out["result"]
    if generation:
        next_step = _v2_next_step({
            "install": "请核对 aspect_tx_shim.elf 摘要和 rolled_back 初始状态，再复查冷启动后的状态。",
            "status": "请核对原厂启动文件或 aspect_tx_shim.elf 的摘要，并检查同一代事务的状态。",
            "uninstall": "请确认 aspect_tx_shim.elf 已卸载，冷启动后复查原厂 bootin.elf 和事务清理结果。",
        }[op_name])
    else:
        next_step = _build_next_step_guidance(op_name, post_state_info, post_drill_info, res)
    md_text = _render_gate2_markdown(
        op_out["markdown_report"],
        op_name,
        post_state_info,
        post_drill_info,
        next_step,
    )

    readback_before: dict[str, Any] = {
        "guard_state": pre_state_info,
        "drill_target": pre_drill_info,
    }
    readback_after: dict[str, Any] = {
        "guard_state": post_state_info,
        "bootin": bootin,
        "bootin_real": bootin_real,
        "drill_target": post_drill_info,
        "rollback_ard1": post_rollback_info,
        "rescue_once": post_rescue_info,
    }
    if op_name == "uninstall":
        readback_before["sen_armed"] = pre_sen_armed_info
        readback_after["sen_armed"] = post_sen_armed_info
        readback_after["forward_ard1"] = _presence_info(post_forward_raw)
        readback_after["forward_ard1_tmp"] = _presence_info(post_forward_tmp_raw)
        if post_sen_smode_info is not None:
            readback_after["sen_smode"] = post_sen_smode_info

    readback_doc: dict[str, Any] = {
        "schema_version": 1,
        "op_name": op_name,
        "op": op_code,
        "before": readback_before,
        "after": readback_after,
    }

    if post_state_raw is not None:
        _write_verified(out_root / "state.bin", post_state_raw)
        written_files.append("state.bin")
    if post_drill_raw is not None:
        _write_verified(out_root / "drill_target.bin", post_drill_raw)
        written_files.append("drill_target.bin")

    _write_verified(
        out_root / "guard_state_readback.json",
        (json.dumps(readback_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
    )
    written_files.append("guard_state_readback.json")


    result_doc: dict[str, Any] = {
        "schema_version": 1,
        "ok": False,
        "assertion_error": None,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": GATE2_SCOPE,
        "op_name": op_name,
        "op": op_code,
        "op_code_name": op_out["op_name"],
        "guard_abi": verified["guard_abi"],
        "tx_generation": generation,
        "effective_flags": effective_flags,
        "firmware_version_confirmed": "2.01",
        "identity": _report_identity(session),
        "staged_bytes_total": op_out["staged_bytes_total"],
        "staged_files": op_out["staged_files"],
        "max_stage_budget_bytes": op_out["max_stage_budget_bytes"],
        "result": res,
        "cleanup_status": op_out["cleanup_status"],
        "readback": readback_doc,
        "next_physical_step": next_step,
        "written_files": sorted(written_files + ["m3_result.json"]),
    }
    _write_verified(
        out_root / "m3_result.json",
        (json.dumps(result_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
    )

    try:
        _assert_post_op_invariants(
            op_name,
            effective_flags,
            op_out,
            post_state_info,
            post_drill_info,
            post_rollback_info=post_rollback_info,
            post_rescue_info=post_rescue_info,
            post_sen_armed_info=post_sen_armed_info,
            post_sen_smode_info=post_sen_smode_info,
            v2_shim=verified["bootin_shim"] if generation else None,
        )
        if generation and op_name == "status" and pre_state_raw != post_state_raw:
            raise RuntimeError("Gate 2 v2 status changed guard state")
        if generation and op_out["staged_bytes_total"] != verified["op_stage_budgets_bytes"][op_name]:
            raise RuntimeError("Gate 2 v2 staging byte count mismatch")
        if (not bootin["present"] or bootin["sha256"] != res.get("bootin_sha256")
                or bootin["bytes"] != res.get("bootin_size")
                or bootin_real["present"] != res.get("bootin_real_present")
                or (bootin_real["present"] and (bootin_real["sha256"] != res.get("bootin_real_sha256")
                                               or bootin_real["bytes"] != res.get("bootin_real_size")))):
            raise RuntimeError("Independent boot image readback differs from worker evidence")
        if op_name == "uninstall" and bootin["sha256"] != m3hm.STOCK_BOOTIN_SHA256:
            raise RuntimeError("Uninstall could not verify the stock boot image")
        if op_name == "uninstall" and (post_forward_raw is not None or post_forward_tmp_raw is not None):
            raise RuntimeError("uninstall 后 forward.ard1 或其临时文件仍然存在")
    except BaseException as exc:
        result_doc["ok"] = False
        result_doc["assertion_error"] = str(exc)
        _write_verified(out_root / "m3_result.md", f"# Gate 2 verification failed\n\n{exc}\n".encode())
        result_doc["written_files"] = sorted(written_files + ["m3_result.json", "m3_result.md"])
        _write_verified(
            out_root / "m3_result.json",
            (json.dumps(result_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        )
        raise

    _write_verified(out_root / "m3_result.md", md_text.encode("utf-8"))
    result_doc["ok"] = True
    result_doc["written_files"] = sorted(written_files + ["m3_result.json", "m3_result.md"])
    _write_verified(out_root / "m3_result.json",
                    (json.dumps(result_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    _print_chinese_summary(
        op_name,
        res,
        op_out["staged_bytes_total"],
        post_state_info,
        post_drill_info,
        out_root,
        next_step,
        verified["max_stage_budget_bytes"],
    )
    return result_doc


def cleanup_gate2_temps(session: Any) -> dict[str, str]:
    """Delete any leftover M3_TEMP_ALLOWLIST files under /tmp/jiritsu/ and verify absent."""
    return m3hm.cleanup_m3_temps(session)


def run_dry_run(
    *,
    op: str | None = None,
    worker_so_path: Path = m3hm.M3_WORKER_SO_PATH,
    manifest_path: Path = DEFAULT_M3_MANIFEST_PATH,
    bootin_shim_path: Path = m3hm.BOOTIN_SHIM_PATH,
    aspect6_spec_path: Path = DEFAULT_ASPECT6_SPEC_PATH,
    universal_dir: Path | None = None,
    guard_abi: str = "auto",
    poll_timeout: float = 30.0,
) -> int:
    """100% offline Gate 2 pre-flight verification with zero USB/PMCA imports."""
    initial_usb = any(m.startswith(("usb", "pmca")) for m in sys.modules)
    info = validate_gate2_guardrails(
        op=op,
        poll_timeout=poll_timeout,
        worker_so_path=worker_so_path,
        manifest_path=manifest_path,
        bootin_shim_path=bootin_shim_path,
        aspect6_spec_path=aspect6_spec_path,
        universal_dir=universal_dir,
        guard_abi=guard_abi,
        require_live_confirmations=False,
    )
    locks = info["locks"]
    shim = info["bootin_shim"]
    worker = info["m3_guard_worker"]
    budgets = info["op_stage_budgets_bytes"]
    drill = info["drill_bundle"]
    usb_loaded = any(m.split(".")[0] in ("usb", "pmca") for m in sys.modules)

    print("=== A7C II (ILCE-7CM2 2.01) Gate 2 Live M3 Dry-Run (100% OFFLINE) ===")
    print(f"Scope Lock                  = {GATE2_SCOPE} (ZERO Aspect6 / .afd1)")
    print(f"CAMERA_WRITE_ENABLED        = {locks['camera_write_enabled']}")
    print(f"M3_LIVE_DEVICE_ENABLED      = {locks['m3_host_manager_live_locked']}")
    print(f"ASPECT6_LIVE_DEVICE_ENABLED = {locks['aspect6_live_device_enabled']}")
    print(f"aspect6_spec.live_device    = {locks['aspect6_spec_live_device_enabled']}")
    print(f"Guard ABI                   = {info['guard_abi']}")
    print(f"USB/PMCA Modules Loaded     = {initial_usb} (prefix scan on entry, includes usb_transport)")
    print(f"PyUSB or PMCA imported      = {usb_loaded}")
    print(
        f"{Path(shim['path']).name:<27} = {shim['path']} "
        f"({shim['bytes']} B, sha256={shim['sha256']})"
    )
    print(
        f"m3_guard_worker.so          = {worker['path']} "
        f"({worker['bytes']} B <= {MAX_WORKER_SO_BYTES} B, sha256={worker['sha256']})"
    )
    print(
        f"Worker Manifest Checks      = {worker['manifest_path']} "
        f"(dt_needed={worker['dt_needed']}, undef_syms={worker['undef_syms']}, rela_count={worker['rela_count']})"
    )
    print(f"M3_TEMP_ALLOWLIST           = {sorted(mc.M3_TEMP_ALLOWLIST)}")
    if info["guard_abi"] == "v2":
        print(f"Transaction generation      = {info['tx_generation']}")
        print(f"Max Staging Budget          = {info['max_stage_budget_bytes']} B")
        for name, size in budgets.items():
            print(f"  - {name:<10}: {size:>5} B")
        return 0
    print(
        f"Harmless Drill Payload      = {drill['target_path']} "
        f"({drill['drill_mut_size']} B -> {drill['drill_orig_size']} B, "
        f"ard={drill['ard_size']} B, self_test={drill['self_test_restored']})"
    )
    print(f"Max Staging Budget          = {m3hm.MAX_M3_STAGE_BUDGET_BYTES} B (40 KiB << 1 MiB)")
    for k in VALID_OPS:
        pct = 100.0 * budgets[k] / m3hm.MAX_M3_STAGE_BUDGET_BYTES
        marker = " [selected]" if op == k else ""
        print(f"  - {k:<10}: {budgets[k]:>5} B ({pct:.2f}% of 40 KiB cap){marker}")
    print(
        "Required Live Confirmations = --confirm-gate2-m3-only --confirm-battery-over-50 "
        "--confirm-firmware 2.01 --op {status|install|arm-drill|uninstall} --output-dir <NEW_OR_EMPTY_DIR>"
    )
    print(
        "Recommended Gate 2 Sequence = status -> install -> [battery-pull cold reboot #1] -> status -> "
        "arm-drill -> [battery-pull cold reboot #2] -> status -> uninstall -> [battery-pull cold reboot #3] -> status"
    )
    return 0


def _build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Sony A7C II (ILCE-7CM2 2.01) Gate 2 Live M3 Boot-Guard & 64 B Drill CLI",
        allow_abbrev=False,
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Run 100%% offline Gate 2 pre-flight & manifest check (default if no mode flag given)",
    )
    mode.add_argument(
        "--live",
        action="store_true",
        help="Connect via macOS USB and run one strictly scoped Gate 2 M3 operation",
    )
    mode.add_argument(
        "--cleanup-only",
        action="store_true",
        help="Connect via macOS USB solely to delete M3_TEMP_ALLOWLIST files under /tmp/jiritsu/",
    )
    ap.add_argument(
        "--op",
        choices=VALID_OPS,
        default=None,
        help="Gate 2 M3 operation: status | install | arm-drill | uninstall",
    )
    ap.add_argument("--confirm-gate2-m3-only", action="store_true")
    ap.add_argument("--i-understand-hardware-risks", action="store_true")
    ap.add_argument("--confirm-battery-over-50", action="store_true")
    ap.add_argument("--confirm-firmware", type=str, default=None)
    ap.add_argument("--output-dir", type=Path, default=None)
    ap.add_argument("--poll-timeout", type=float, default=30.0)
    ap.add_argument("--no-wbi-drop", action="store_true")
    ap.add_argument("--worker-so", type=Path, default=m3hm.M3_WORKER_SO_PATH)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_M3_MANIFEST_PATH)
    ap.add_argument("--bootin-shim", type=Path, default=m3hm.BOOTIN_SHIM_PATH)
    ap.add_argument("--universal-dir", type=Path)
    ap.add_argument("--guard-abi", choices=("auto", "v1", "v2"), default="auto")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    universal = args.universal_dir is not None or args.guard_abi == "v2"
    pin = None
    if universal and (args.live or args.cleanup_only):
        pin = _universal_live_pin(args)
        if args.cleanup_only or pin is None or args.op not in ("install", "uninstall", "status"):
            raise RuntimeError("Universal Gate 2 is offline only")
    options = {
        "universal_dir": args.universal_dir,
        "guard_abi": _resolve_guard_abi(args.guard_abi, args.universal_dir),
        "worker_so_path": args.worker_so,
        "manifest_path": args.manifest,
        "bootin_shim_path": args.bootin_shim,
        "poll_timeout": args.poll_timeout,
    }
    if args.live:
        guard = validate_gate2_guardrails(
            op=args.op,
            confirm_gate2_m3_only=args.confirm_gate2_m3_only,
            confirm_battery_over_50=args.confirm_battery_over_50,
            confirm_firmware=args.confirm_firmware,
            output_dir=args.output_dir,
            require_live_confirmations=True,
            **options,
        )
        with Gate2M3Session(
            expected_serial_sha256=pin,
            universal_live_opt_in=bool(
                pin is not None and args.universal_dir is not None and args.guard_abi != "v1"
            ),
        ) as session:
            report = run_gate2_op(
                session, args.op, guard["output_dir"], wbi_drop=not args.no_wbi_drop, **options,
            )
        print(
            f"[OK] Gate 2 {args.op} complete: result_json={guard['output_dir'] / 'm3_result.json'}, "
            f"status_rc={report['result']['status_rc']}"
        )
        return 0

    if args.cleanup_only:
        _verify_safety_locks(DEFAULT_ASPECT6_SPEC_PATH)
        with Gate2M3Session() as session:
            status = cleanup_gate2_temps(session)
        print(f"[OK] Gate 2 cleanup status: {json.dumps(status)}")
        return 0

    return run_dry_run(op=args.op, **options)


if __name__ == "__main__":
    raise SystemExit(main())
