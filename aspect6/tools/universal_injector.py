"""Offline Aspect6 session checkpoints, local integrity checks and diagnostics."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import inspect
import io
import json
import math
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess
import sys
import tempfile
import time
from zipfile import ZIP_DEFLATED, ZipFile


ASPECT6_LIVE_DEVICE_ENABLED = False
CAMERA_WRITE_ENABLED = False
ROOT = Path(__file__).resolve().parents[2]
WORKERS = (
    ("guard/gate1", "gate1_probe.so", "gate1_build_manifest.json", "guard/gate1/tools/build_gate1_probe.py"),
    ("guard/m3", "m3_guard_worker.so", "m3_build_manifest.json", "guard/m3/tools/build_m3_worker.py"),
    ("aspect6/applier", "aspect6_apply_worker.so", "applier_build_manifest.json", "aspect6/applier/tools/build_applier_worker.py"),
)
READ_TARGETS = ("/usr/bin/bootin.elf", "/cp/cpapp-b.bin")
CORE_FILES = ("appFw.so", "cpapp-b.bin", "av-cam.bin", "libmpr.so",
              "image_00_32_IPSX.uxc", "bootin.elf")
STATE = "workflow_state.json"
BUILD = "universal_build"
SUMMARY = f"{BUILD}/universal_build_summary.json"
REPORTS = (STATE, "preflight_report.json", "preflight_report.md",
           f"{BUILD}/UNIVERSAL_BUILD_REPORT.md", SUMMARY)
PIN = "A7C2_PINNED_SERIAL_SHA256"
UNLOCK = "A7C2_UNLOCK_UNIVERSAL_LIVE"
VALID_STAGES = frozenset({
    "not_started", "prepare_workers", "awaiting_baseline", "gate1_backup",
    "preflight", "conflict_blocked", "universal_build", "gate2_install_pending",
    "gate2_dry_run", "gate3_dry_run", "dry_run_build_only", "dry_run_complete",
    "awaiting_reboot_after_guard_install", "awaiting_reboot_after_stage_apply",
    "completed", "awaiting_reboot_after_stage_rollback", "rolled_back_clean",
})
SHOT_CHECKLIST = [
    "原厂 4 档（3:2 / 4:3 / 16:9 / 1:1）× L/M/S 共 12 张直出核对",
    "新增 6 档（17:6 / 65:24 / 5:4 / 7:6 / 21:9 / 2.35:1）× L/M/S 共 18 张直出核对（注意 21:9 与 2.35:1 相差 16 px）",
    "逐项检查 17:6 / 65:24 / 5:4 / 7:6 / 21:9 / 2.35:1 在全画幅和 APS-C 下的取景遮罩、回放边界与 EXIF 比例",
    "检查对焦、自动回看、放大回放、休眠唤醒及既有第三方功能",
]
GATE1 = "guard/gate1/tools/gate1_readonly_probe.py"
GATE2 = "guard/m3/tools/gate2_live_m3.py"
GATE3 = "aspect6/applier/tools/gate3_live_aspect6.py"
PREFLIGHT = "aspect6/tools/preflight_baseline.py"
BUILDER = "aspect6/tools/build_universal.py"


def _json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} 需要 JSON 对象")
    return value


def _worker(directory: str, name: str, manifest: str) -> dict:
    from elftools.elf.elffile import ELFFile

    path = ROOT / directory / "build" / name
    entry = _json(path.with_name(manifest)).get(name.replace(".", "_"))
    if not isinstance(entry, dict) or not 0 < path.stat().st_size <= 32768:
        raise ValueError("清单缺项或文件大小异常")
    with path.open("rb") as stream:
        data = stream.read(32769)
    expected = {
        "path": path.relative_to(ROOT).as_posix(), "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(), "e_machine": "EM_AARCH64",
        "e_type": "ET_DYN", "dt_needed": [], "undef_syms": [], "rela_count": 0,
    }
    if len(data) > 32768 or any(type(entry.get(k)) is not type(v) or entry[k] != v for k, v in expected.items()):
        raise ValueError("构建清单与文件不符")
    elf = ELFFile(io.BytesIO(data))
    dynamic = elf.get_section_by_name(".dynamic")
    symbols = elf.get_section_by_name(".dynsym")
    if (elf.elfclass != 64 or not elf.little_endian or elf["e_machine"] != "EM_AARCH64"
            or elf["e_type"] != "ET_DYN" or dynamic is None
            or any(tag.entry.d_tag == "DT_NEEDED" for tag in dynamic.iter_tags())
            or (symbols and any(s["st_shndx"] == "SHN_UNDEF" and (i or s.name)
                                for i, s in enumerate(symbols.iter_symbols())))
            or any(s["sh_type"] in ("SHT_REL", "SHT_RELA") and s["sh_size"] for s in elf.iter_sections())):
        raise ValueError("ELF 校验失败")
    return expected


def _zig_env() -> dict[str, str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
    temp = Path(tempfile.gettempdir()) if os.name == "nt" else Path("/tmp")
    env.setdefault("ZIG_GLOBAL_CACHE_DIR", str(temp / "zig-cache"))
    env.setdefault("ZIG_LOCAL_CACHE_DIR", str(temp / "zig-local-cache"))
    if sys.platform == "win32" and env.get("WINDIR"):
        font = Path(env["WINDIR"]) / "Fonts" / "arialbd.ttf"
        if font.is_file():
            env.setdefault("ASPECT6_ICON_FONT", str(font))
    env.pop("A7C2_UNLOCK_UNIVERSAL_LIVE", None)
    env.pop(PIN, None)
    return env


def _build_worker_script(builder_rel: str, runner) -> None:
    builder_path = ROOT / builder_rel
    if not builder_path.is_file():
        raise RuntimeError(f"缺少构建脚本: {builder_rel}")
    cmd = [sys.executable, "-B", str(builder_path)]
    env = _zig_env()
    res = (runner(cmd, env) if runner is not None else
           subprocess.run(cmd, env=env, cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace"))
    if res.returncode != 0:
        raise subprocess.CalledProcessError(res.returncode, builder_path.name)


def prepare_workers(*, force: bool = False, runner=None) -> dict:
    """Verify the 3 local AArch64 C workers; auto-build missing ones or rebuild on force."""
    from elftools.common.exceptions import ELFError

    workers = {}
    rebuilt: list[str] = []
    for directory, name, manifest, builder in WORKERS:
        worker_path = ROOT / directory / "build" / name
        manifest_path = worker_path.with_name(manifest)
        has_worker = worker_path.is_file()
        has_manifest = manifest_path.is_file()
        if not force and has_worker != has_manifest:
            raise RuntimeError(
                f"{name} 产物与构建清单不完整（仅存在其中一项），已拒绝静默重建；请核查后使用 --force 重新编译"
            )
        valid = None
        if not force and has_worker and has_manifest:
            try:
                valid = _worker(directory, name, manifest)
            except (OSError, ValueError, ELFError) as exc:
                raise RuntimeError(f"{name} 清单或 ELF 校验失败: {exc}") from exc
        if valid is None:
            if not (ROOT / builder).is_file():
                raise RuntimeError(f"{name} 缺失且找不到构建脚本: {builder}")
            _build_worker_script(builder, runner)
            rebuilt.append(name)
            try:
                valid = _worker(directory, name, manifest)
            except (OSError, ValueError, ELFError) as exc:
                raise RuntimeError(f"{name} 重建后仍未通过清单与 ELF 校验: {exc}") from exc
        workers[name] = valid
    return {
        "status": "WORKERS_VERIFIED",
        "workers": workers,
        "rebuilt": rebuilt,
        "usb_enumerated": False,
        "exit_code": 0,
    }


def _check_reads(session, rounds: int, limit: float) -> dict:
    records = {}
    for _ in range(rounds):
        for path in READ_TARGETS:
            start = time.monotonic()
            data = session.read_path(path)
            elapsed = time.monotonic() - start
            if elapsed > limit:
                raise TimeoutError(f"{path} 读取超时")
            if not isinstance(data, (bytes, bytearray)):
                raise RuntimeError(f"{path} 读取失败")
            digest = hashlib.sha256(data).hexdigest()
            record = records.setdefault(path, {"bytes": len(data), "sha256": digest, "max_read_seconds": 0})
            if record["sha256"] != digest:
                raise RuntimeError(f"{path} SHA-256 不一致")
            record["max_read_seconds"] = max(record["max_read_seconds"], round(elapsed, 6))
    return {"ok": True, "targets": records}


def run_usb_check(*, rounds: int = 3, max_read_seconds: float = 20.0,
                  live: bool = False, _session=None) -> dict:
    """Describe the plan, run an injected reader check, or run live read-only stability check."""
    if (type(rounds) is not int or rounds < 2 or type(max_read_seconds) not in (int, float)
            or not math.isfinite(max_read_seconds) or max_read_seconds <= 0):
        raise ValueError("轮数至少为 2，超时必须是有限正数")
    if CAMERA_WRITE_ENABLED is not False:
        raise RuntimeError("CAMERA_WRITE_ENABLED must remain False")
    from guard.gate1.tools import usb_transport

    if _session is None and not live:
        details = {"status": "DRY_RUN", "targets": READ_TARGETS, "doctor": usb_transport.diagnose_host_environment()}
        return {"status": "PASS", **details, "rounds": rounds, "max_read_seconds": max_read_seconds,
                "read_only": True, "usb_enumerated": False, "exit_code": 0}

    check = getattr(usb_transport, "run_usb_stability_check", None)

    def _run_on(sess):
        use_check = check
        if use_check is not None:
            try:
                inspect.signature(sess.read_path).bind(READ_TARGETS[0], missing=False)
            except (TypeError, ValueError):
                use_check = None
        res = (use_check(sess, targets=READ_TARGETS, rounds=rounds, max_read_seconds=max_read_seconds)
               if use_check else _check_reads(sess, rounds, max_read_seconds))
        if res.get("ok") is not True:
            raise RuntimeError("USB 读取稳定性校验失败")
        return res

    if _session is not None:
        details = _run_on(_session)
        return {"status": "PASS", **details, "rounds": rounds, "max_read_seconds": max_read_seconds,
                "read_only": True, "usb_enumerated": False, "exit_code": 0}

    with usb_transport.Gate1ReadOnlySession() as sess:
        details = _run_on(sess)
        normal_returned = getattr(sess, "normal_usb_returned", True)
        notice = getattr(sess, "recovery_notice", None)
    normal_returned = getattr(sess, "normal_usb_returned", normal_returned)
    notice = getattr(sess, "recovery_notice", notice)
    status = "PASS" if normal_returned is not False else "PASS_NEEDS_COLD_REBOOT"
    result = {
        "status": status, **details, "rounds": rounds, "max_read_seconds": max_read_seconds,
        "read_only": True, "normal_usb_returned": normal_returned,
        "usb_enumerated": True, "exit_code": 0,
    }
    if notice:
        result["recovery_notice"] = notice
    return result


def _child(script: str, args: list, runner, *, live_serial: str | None = None) -> int:
    if live_serial is None and script in (GATE1, GATE2, GATE3) and args[:1] != ["--dry-run"]:
        raise RuntimeError("离线模式设备检查必须使用 --dry-run")
    cmd = [sys.executable, "-B", str(ROOT / script), *map(str, args)]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
    if live_serial is not None:
        if not re.fullmatch(r"[0-9a-f]{64}", live_serial) or live_serial == "0" * 64:
            raise ValueError("实机操作必须绑定非零的 64 位 serial_sha256")
        env["A7C2_UNLOCK_UNIVERSAL_LIVE"] = "1"
        env[PIN] = live_serial
    else:
        env.pop("A7C2_UNLOCK_UNIVERSAL_LIVE", None)
        env.pop(PIN, None)
    if script == BUILDER:
        env = {**_zig_env(), **{k: v for k, v in env.items() if k not in ("ZIG_GLOBAL_CACHE_DIR", "ZIG_LOCAL_CACHE_DIR")}}
        temp = Path(tempfile.gettempdir()) if os.name == "nt" else Path("/tmp")
        env["ZIG_GLOBAL_CACHE_DIR"] = str(temp / "zig-cache")
        env["ZIG_LOCAL_CACHE_DIR"] = str(temp / "zig-local-cache")
    if live_serial is None:
        env.pop("A7C2_UNLOCK_UNIVERSAL_LIVE", None)
        env.pop(PIN, None)
    result = (runner(cmd, env) if runner is not None else
              subprocess.run(cmd, env=env, cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace"))
    if result.returncode and not (script == PREFLIGHT and result.returncode == 2):
        raise subprocess.CalledProcessError(result.returncode, Path(script).name)
    return result.returncode


def _checked_dir(raw_path, label: str, *, must_exist: bool = False) -> Path:
    path = Path(raw_path)
    if path.is_symlink():
        raise ValueError(f"拒绝符号链接{label}")
    abs_path = Path(os.path.abspath(path))
    sys_links = {Path("/var"), Path("/tmp"), Path("/etc")}
    for ancestor in abs_path.parents:
        if ancestor == Path(ancestor.anchor) or ancestor in sys_links:
            continue
        if ancestor.is_symlink():
            raise ValueError(f"拒绝含符号链接祖先目录的{label}")
    resolved = path.resolve()
    if must_exist and not resolved.is_dir():
        raise ValueError(f"{label}不存在或不是目录")
    return resolved


def _state_exists(session: Path) -> bool:
    return _member(session, STATE).exists()


def _next_evidence_dir(session: Path, prefix: str) -> Path:
    base = session / prefix
    if base.is_symlink():
        raise ValueError(f"拒绝符号链接证据目录 {prefix}")
    if not base.exists() or (base.is_dir() and not any(base.iterdir())):
        return base
    for idx in range(2, 100):
        cand = session / f"{prefix}_{idx:02d}"
        if cand.is_symlink():
            raise ValueError(f"拒绝符号链接证据目录 {cand.name}")
        if not cand.exists() or (cand.is_dir() and not any(cand.iterdir())):
            return cand
    raise RuntimeError(f"证据目录 {prefix} 重试次数过多")


def _output(path: Path, *inputs: Path) -> None:
    protected = ("backups", "extracted", "refs", "guard", "aspect6/applier", "launchers")
    if path == ROOT or any(path.is_relative_to(root) for root in (*inputs, *(ROOT / p for p in protected))):
        raise ValueError("输出位置与只读目录重叠")


def _member(session: Path, name: str) -> Path:
    path = session / name
    if path.is_symlink() or path.resolve() != path:
        raise ValueError(f"拒绝链接或越界路径 {name}")
    if path.exists() and (not path.is_file() or path.stat().st_nlink != 1):
        raise ValueError(f"不是独立普通文件 {name}")
    return path


def _state() -> dict:
    return {
        "schema_version": 1, "stage": "not_started", "mode": "dry_run", "resolved_profile": None,
        "tx_generation": None, "bytes_worst_case": None, "baseline_rel": None, "artifacts": {},
        "host_roundtrip": None, "skipped_checks": [], "external_baseline": False,
        "completed_stages": [], "updated_at_utc": None, "serial_pinned": False, "serial_pin_prefix": None,
    }


def _save(session: Path, state: dict, stage: str, *, done: bool = False) -> None:
    # The shared publisher writes bytes and replaces a closed temporary file on both platforms.
    from aspect6.config.offline_paths import write_output

    state.update(stage=stage, updated_at_utc=datetime.now(timezone.utc).isoformat())
    if done and stage not in state["completed_stages"]:
        state["completed_stages"].append(stage)
    write_output(_member(session, STATE), json.dumps(state, ensure_ascii=False, indent=2) + "\n")


def _relative(name) -> bool:
    if not isinstance(name, str) or not name or "\\" in name or "\x00" in name:
        return False
    path = PureWindowsPath(name)
    return (not path.anchor and ".." not in path.parts and name != "."
            and _clean_text("/" + name) == "/" + name)


def _load(session: Path) -> dict:
    file = _member(session, STATE)
    if not file.exists():
        return _state()
    state = _json(file)
    if (type(state.get("schema_version")) is not int or state["schema_version"] != 1
            or state.get("mode") not in ("dry_run", "live") or not isinstance(state.get("stage"), str)):
        raise ValueError("不支持的会话状态")
    state = {k: state.get(k, v) for k, v in _state().items()}
    for key, length in (("serial_pin_prefix", 12), ("tx_generation", 64)):
        value = state[key]
        if value is not None and (not isinstance(value, str) or not re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", value)):
            raise ValueError(f"会话字段 {key} 无效")
    if ((state["baseline_rel"] is not None and not _relative(state["baseline_rel"]))
            or not isinstance(state["artifacts"], dict)
            or not all(_relative(p) for p in state["artifacts"].values())):
        raise ValueError("会话路径无效")
    if (not isinstance(state["completed_stages"], list) or not isinstance(state["skipped_checks"], list)
            or state["stage"] not in VALID_STAGES
            or not all(isinstance(s, str) and re.fullmatch(r"[a-z][a-z0-9_]*", s)
                       for s in [*state["completed_stages"], *state["skipped_checks"]])):
        raise ValueError("会话阶段无效")
    return state


def _verify_status_evidence(session: Path, state: dict, folder: str, expected_phase: str) -> tuple[bool, str | None]:
    path = _member(session, folder + "/a6_result.json")
    result = _json(path) if path.exists() else {}
    try:
        decoded = result["readback"]["after"]["guard_state"]["decoded"]
    except (KeyError, TypeError):
        decoded = None
    if not isinstance(decoded, dict):
        return False, None
    phase = decoded.get("phase")
    generation = state.get("tx_generation")
    verified = (
        result.get("ok") is True
        and result.get("op_name") == "status"
        and phase == expected_phase
        and isinstance(generation, str)
        and result.get("tx_generation") == decoded.get("generation") == generation
    )
    return verified, phase


def _recorded_phase(session: Path, state: dict) -> dict:
    """Compare existing status evidence to the checkpoint, never advance it."""
    if state["stage"] in ("awaiting_reboot_after_stage_apply", "completed"):
        base_folder, expected = "gate3_post_commit_status", "committed"
    elif state["stage"] in ("awaiting_reboot_after_stage_rollback", "rolled_back_clean"):
        base_folder, expected = "gate3_post_rollback_status", "rolled_back"
    else:
        return {}
    folder = state.get("artifacts", {}).get(base_folder, base_folder)
    if not _relative(folder):
        return {"phase_verified": False, "recorded_phase": None}
    verified, phase = _verify_status_evidence(session, state, folder, expected)
    info = {"phase_verified": verified, "recorded_phase": phase}
    if verified and phase == "committed":
        info["shot_checklist"] = list(SHOT_CHECKLIST)
    return info


def get_workflow_status(session_dir: Path) -> dict:
    session = _checked_dir(session_dir, "会话目录")
    state = _load(session)
    return {**state, **_recorded_phase(session, state), "status": state["stage"],
            "usb_enumerated": False, "exit_code": 0}


def _baseline(session: Path, supplied, previous: dict) -> Path | None:
    if supplied is not None:
        return _checked_dir(supplied, "基线目录")
    rel = previous.get("baseline_rel")
    if rel:
        raw = session / rel
        if raw.is_symlink():
            raise ValueError("拒绝符号链接备份目录")
        path = raw.resolve()
        if Path(rel).is_absolute() or not path.is_relative_to(session) or path == session:
            raise ValueError("会话中的备份路径越界")
        return path
    primary = session / "backup_primary/original"
    if primary.is_symlink():
        raise ValueError("拒绝符号链接备份目录")
    if primary.is_dir() and not previous.get("external_baseline"):
        if primary.resolve() != primary:
            raise ValueError("拒绝链接备份目录")
        return primary
    return None


def _resolve_full_serial(session: Path, baseline: Path | None) -> str | None:
    candidates = []
    if baseline is not None:
        candidates.append(baseline.parent / "gate1_manifest.json")
        if baseline.is_relative_to(session / "backup_primary"):
            candidates.append(session / "backup_primary/gate1_manifest.json")
    candidates.append(session / "backup_primary/gate1_manifest.json")
    for path in candidates:
        if path.is_symlink():
            raise ValueError("拒绝符号链接清单")
        if path.is_file():
            identity = _json(path).get("identity")
            val = identity.get("serial_sha256") if isinstance(identity, dict) else None
            if isinstance(val, str) and re.fullmatch(r"[a-fA-F0-9]{64}", val) and val != "0" * 64:
                return val.lower()
    env_val = os.environ.get(PIN, "")
    if isinstance(env_val, str) and re.fullmatch(r"[a-fA-F0-9]{64}", env_val) and env_val != "0" * 64:
        return env_val.lower()
    return None


def _pin_prefix(session: Path, baseline: Path) -> str | None:
    serial = _resolve_full_serial(session, baseline)
    return serial[:12] if serial else None


def _cold_reboot_hint() -> str:
    base = (
        "请拔掉 USB 线，关闭相机电源，取出电池并静置至少 60 秒让主板电容彻底放电，"
        "装回电池开机并切换 USB 为「影像传输（MSC）」，再重新运行同一命令自动续跑。"
    )
    if sys.platform == "win32":
        return base + " Windows 提示：若相机停留在 USB 054C:096F，拔电池断电冷启即可恢复。"
    return base


def _validate_live_confirmations(battery, firmware, hardware) -> None:
    if ASPECT6_LIVE_DEVICE_ENABLED is not False or CAMERA_WRITE_ENABLED is not False:
        raise RuntimeError("静态离线写锁异常")
    if battery is not True or firmware != "2.01" or hardware is not True:
        raise ValueError(
            "实机模式必须同时确认：--confirm-battery-over-50、--confirm-firmware 2.01 与 --i-understand-hardware-risks"
        )
    if os.environ.get(UNLOCK) != "1":
        raise RuntimeError("实机模式必须同时设置环境变量 A7C2_UNLOCK_UNIVERSAL_LIVE=1")


def _offline_only(live, battery, firmware, hardware) -> None:
    if ASPECT6_LIVE_DEVICE_ENABLED is not False or CAMERA_WRITE_ENABLED is not False:
        raise RuntimeError("离线锁异常")
    if live:
        _validate_live_confirmations(battery, firmware, hardware)


def _has_baseline(baseline: Path) -> bool:
    from aspect6.config.offline_paths import find_string_uxc_dir

    if not all((baseline / name).is_file() for name in CORE_FILES):
        return False
    try:
        find_string_uxc_dir(baseline)
    except ValueError:
        return False
    return True


def _result(state: dict, status: str, message: str, code: int = 0) -> dict:
    return {**state, "status": status, "exit_code": code, "message": message, "usb_enumerated": False}


def _preflight(session, state, baseline, official_args, runner) -> dict | None:
    complete = _has_baseline(baseline)
    if complete:
        _save(session, state, "gate1_backup", done=True)
    args = ["--baseline-dir", baseline, *official_args, "--json-out", session / REPORTS[1],
            "--md-out", session / REPORTS[2]]
    rc = _child(PREFLIGHT, args, runner)
    report = _member(session, REPORTS[1])
    if report.is_file():
        state["artifacts"]["preflight"] = REPORTS[1]
    if _member(session, REPORTS[2]).is_file():
        state["artifacts"]["preflight_md"] = REPORTS[2]
    if rc == 2 or not complete:
        _save(session, state, "conflict_blocked")
        return None
    data = _json(report)
    if data.get("classification") == "conflict_blocked" or data.get("conflicts"):
        _save(session, state, "conflict_blocked")
        return None
    if data.get("target_count") != 73 or data.get("live_device_enabled") is not False:
        raise RuntimeError("预检报告无效或目标数量不是 73")
    _save(session, state, "preflight", done=True)
    return data


def _verified_summary(summary: dict) -> dict:
    from aspect6.config.offline_paths import VALID_PROFILES

    proof = {"status": "PASS", "forward_sha256_match": 73, "rollback_sha256_match": 73}
    size = summary.get("bytes_worst_case")
    generation = summary.get("tx_generation")
    if (summary.get("status") != "PASS" or summary.get("live_device_enabled") is not False
            or summary.get("conflicts") != [] or summary.get("exit_code") != 0
            or summary.get("host_roundtrip") != proof
            or summary.get("resolved_profile") not in VALID_PROFILES
            or not isinstance(generation, str) or not re.fullmatch(r"[0-9a-f]{64}", generation)
            or type(size) is not int or not 0 < size < 1024 ** 2):
        raise RuntimeError("构建报告无效，需通过 73/73 双向校验且写入预算小于 1 MiB")
    return {key: summary[key] for key in ("resolved_profile", "tx_generation", "bytes_worst_case", "host_roundtrip")}


def _build(session, state, baseline, official_args, profile, skip_shim, report, runner):
    path = _member(session, SUMMARY)
    # Reuse only a matching build. The following two offline gates recheck its artifacts.
    summary = _json(path) if path.is_file() else {}
    if (skip_shim or not summary.get("shim") or summary.get("preflight") != report
            or profile not in ("auto", summary.get("resolved_profile"))):
        args = ["--baseline-dir", baseline, "--out-dir", session / BUILD, "--profile", profile,
                *official_args]
        if skip_shim:
            args.append("--skip-shim")
        _child(BUILDER, args, runner)
        summary = _json(_member(session, SUMMARY))
    if (summary.get("preflight") != report or profile not in ("auto", summary.get("resolved_profile"))
            or (summary.get("shim") is None) != skip_shim):
        raise RuntimeError("构建与本次预检或配置不匹配")
    state.update(_verified_summary(summary))
    state["artifacts"].update(universal_build=BUILD, summary=SUMMARY)
    _save(session, state, "universal_build", done=True)


def _dry_gates(session, baseline, runner, *, state=None):
    common = ["--dry-run", "--universal-dir", session / BUILD, "--guard-abi", "v2"]
    gates = (("gate2_dry_run", GATE2, common),
             ("gate3_dry_run", GATE3, [*common, "--baseline-dir", baseline]))
    for name, tool, args in (gates if state is not None else reversed(gates)):
        _child(tool, args, runner)
        if state is not None:
            _save(session, state, name, done=True)


def _new_session(session, baseline, official):
    inputs = [p for p in (baseline, official) if p is not None]
    _output(session, *inputs)
    for root in inputs:
        if root.is_relative_to(session / BUILD):
            raise ValueError("构建目录与只读输入重叠")
    for name in REPORTS:
        _member(session, name)
    session.mkdir(parents=True, exist_ok=True)
    state = _state()
    if baseline is not None:
        prefix = _pin_prefix(session, baseline)
        state.update(serial_pinned=bool(prefix), serial_pin_prefix=prefix)
        if baseline.is_relative_to(session):
            rel = baseline.relative_to(session).as_posix()
            if not _relative(rel):
                raise ValueError("备份相对路径含敏感信息")
            state["baseline_rel"] = rel
        else:
            state["external_baseline"] = True
    return state


def _read_decoded_phase(session: Path, folder: str) -> str | None:
    path = _member(session, folder + "/a6_result.json")
    if not path.is_file():
        return None
    doc = _json(path)
    try:
        decoded = doc["readback"]["after"]["guard_state"]["decoded"]
    except (KeyError, TypeError):
        return None
    return decoded.get("phase") if isinstance(decoded, dict) else None


def _check_serial_continuity(state: dict, serial: str) -> None:
    recorded = state.get("serial_pin_prefix")
    if not isinstance(recorded, str) or len(recorded) != 12 or serial[:12] != recorded:
        raise RuntimeError("会话缺少有效序列号指纹或与当前相机不一致，已阻止续跑")


def _m3_guard_state(session: Path, folder: str, generation: str | None) -> str:
    path = _member(session, folder + "/m3_result.json")
    if not path.is_file() or not isinstance(generation, str):
        return "unknown"
    doc = _json(path)
    if doc.get("ok") is not True:
        return "unknown"
    after = doc.get("readback", {}).get("after", {}) if isinstance(doc.get("readback"), dict) else {}
    gs = after.get("guard_state", {}) if isinstance(after, dict) else {}
    decoded = gs.get("decoded") if isinstance(gs, dict) else None
    if isinstance(decoded, dict) and decoded.get("generation") == generation:
        return "installed"
    br = after.get("bootin_real", {}) if isinstance(after, dict) else {}
    rb = after.get("rollback_ard1", {}) if isinstance(after, dict) else {}
    if (isinstance(br, dict) and br.get("present") is False
            and isinstance(gs, dict) and gs.get("present") is False
            and (not isinstance(rb, dict) or rb.get("present", False) is False)):
        return "absent"
    return "unknown"


def _m3_guard_installed(session: Path, folder: str, generation: str | None) -> bool:
    return _m3_guard_state(session, folder, generation) == "installed"


def _run_inject_live(session: Path, previous: dict, state_existed: bool, baseline: Path | None,
                     second_backup_dir, official: Path | None, profile: str, skip_shim: bool, runner) -> dict:
    if skip_shim:
        raise ValueError("实机模式禁止 --skip-shim")
    official_args = ["--official-dir", official] if official else []
    stage = previous.get("stage", "not_started")
    if state_existed and previous.get("mode") != "live":
        raise RuntimeError("禁止实机模式复用离线演练会话，请使用独立会话目录")
    if stage not in (
        "not_started", "universal_build", "gate2_install_pending",
        "awaiting_reboot_after_guard_install", "awaiting_reboot_after_stage_apply",
    ):
        raise RuntimeError(f"当前阶段 {stage!r} 不可重复执行实机注入")

    # Resumed Stage 7: verify TX_COMMITTED after cold reboot #2
    if stage == "awaiting_reboot_after_stage_apply":
        if baseline is None:
            raise ValueError("续跑校验需要 --baseline-dir 或会话内 backup_primary/original")
        serial = _resolve_full_serial(session, baseline)
        if not serial:
            raise RuntimeError("找不到非零 A7C2_PINNED_SERIAL_SHA256，无法执行实机续跑")
        _check_serial_continuity(previous, serial)
        uni = session / BUILD
        g3_common = [
            "--live", "--universal-dir", uni, "--guard-abi", "v2",
            "--baseline-dir", baseline,
            "--confirm-gate2-passed", "--confirm-battery-over-50",
            "--confirm-firmware", "2.01", "--i-understand-hardware-risks",
        ]
        out_dir = _next_evidence_dir(session, "gate3_post_commit_status")
        previous["artifacts"]["gate3_post_commit_status"] = out_dir.name
        _save(session, previous, stage)
        _child(GATE3, [*g3_common, "--op", "status", "--output-dir", out_dir],
               runner, live_serial=serial)
        verified, phase = _verify_status_evidence(session, previous, out_dir.name, "committed")
        if not verified:
            raise RuntimeError(
                f"冷启提交尚未确认：当前 GuardState phase={phase!r} 或代次不匹配，请停留在取景界面 >= 35 秒后再重试 status"
            )
        _save(session, previous, "completed", done=True)
        return {**_result(previous, "COMPLETED", "Aspect6 六画幅已完成 TX_COMMITTED 实机提交。"),
                "shot_checklist": list(SHOT_CHECKLIST), "usb_enumerated": True}

    # Resumed Stage 5b: recover from interrupted Gate 2 install / checkpoint write
    if stage in ("universal_build", "gate2_install_pending"):
        if baseline is None:
            raise ValueError("续跑校验需要 --baseline-dir 或会话内 backup_primary/original")
        serial = _resolve_full_serial(session, baseline)
        if not serial:
            raise RuntimeError("找不到非零 A7C2_PINNED_SERIAL_SHA256，无法执行实机续跑")
        _check_serial_continuity(previous, serial)
        uni = session / BUILD
        g2_common = [
            "--live", "--universal-dir", uni, "--guard-abi", "v2",
            "--confirm-gate2-m3-only", "--confirm-battery-over-50",
            "--confirm-firmware", "2.01", "--i-understand-hardware-risks",
        ]
        st_out = _next_evidence_dir(session, "gate2_recovery_status")
        previous["artifacts"]["gate2_recovery_status"] = st_out.name
        _save(session, previous, "gate2_install_pending")
        _child(GATE2, [*g2_common, "--op", "status", "--output-dir", st_out],
               runner, live_serial=serial)
        if _m3_guard_installed(session, st_out.name, previous.get("tx_generation")):
            _save(session, previous, "awaiting_reboot_after_guard_install", done=True)
            return {**_result(
                previous, "AWAITING_COLD_REBOOT",
                "检测到 Gate 2 v2 早启守卫已安装（已恢复断点）。" + _cold_reboot_hint(),
            ), "usb_enumerated": True}
        g2_out = _next_evidence_dir(session, "gate2_install")
        previous["artifacts"]["gate2_install"] = g2_out.name
        _save(session, previous, "gate2_install_pending")
        _child(GATE2, [*g2_common, "--op", "install", "--output-dir", g2_out],
               runner, live_serial=serial)
        _save(session, previous, "awaiting_reboot_after_guard_install", done=True)
        return {**_result(
            previous, "AWAITING_COLD_REBOOT",
            "Gate 2 v2 早启守卫（aspect_tx_shim.elf）已安装。" + _cold_reboot_hint(),
        ), "usb_enumerated": True}

    # Resumed Stage 6: verify Gate 2 v2 status -> Gate 3 v2 precheck -> Gate 3 v2 stage-apply
    if stage == "awaiting_reboot_after_guard_install":
        if baseline is None:
            raise ValueError("续跑校验需要 --baseline-dir 或会话内 backup_primary/original")
        serial = _resolve_full_serial(session, baseline)
        if not serial:
            raise RuntimeError("找不到非零 A7C2_PINNED_SERIAL_SHA256，无法执行实机续跑")
        _check_serial_continuity(previous, serial)
        uni = session / BUILD
        g2_common = [
            "--live", "--universal-dir", uni, "--guard-abi", "v2",
            "--confirm-gate2-m3-only", "--confirm-battery-over-50",
            "--confirm-firmware", "2.01", "--i-understand-hardware-risks",
        ]
        g2_out = _next_evidence_dir(session, "gate2_post_reboot_status")
        previous["artifacts"]["gate2_post_reboot_status"] = g2_out.name
        _child(GATE2, [*g2_common, "--op", "status", "--output-dir", g2_out],
               runner, live_serial=serial)
        g3_common = [
            "--live", "--universal-dir", uni, "--guard-abi", "v2",
            "--baseline-dir", baseline,
            "--confirm-gate2-passed", "--confirm-battery-over-50",
            "--confirm-firmware", "2.01", "--i-understand-hardware-risks",
        ]
        pre_out = _next_evidence_dir(session, "gate3_precheck")
        previous["artifacts"]["gate3_precheck"] = pre_out.name
        _child(GATE3, [*g3_common, "--op", "precheck", "--output-dir", pre_out],
               runner, live_serial=serial)
        apply_out = _next_evidence_dir(session, "gate3_stage_apply")
        previous["artifacts"]["gate3_stage_apply"] = apply_out.name
        _child(GATE3, [*g3_common, "--op", "stage-apply", "--output-dir", apply_out],
               runner, live_serial=serial)
        _save(session, previous, "awaiting_reboot_after_stage_apply", done=True)
        return {**_result(
            previous, "AWAITING_COLD_REBOOT",
            "Gate 3 v2 事务已排队（TX_QUEUED，用户态零改写目标文件）。"
            + _cold_reboot_hint()
            + " 开机后请停留在拍摄取景界面至少 35 秒等待看门狗提交 TX_COMMITTED。",
        ), "usb_enumerated": True}

    # Initial Stages 1..5: validate outputs -> prepare_workers -> gate1_backup -> preflight -> build -> gate2 install
    second_dir = _checked_dir(second_backup_dir, "第二备份目录") if second_backup_dir is not None else None
    pre_inputs = [p for p in (baseline, official, second_dir) if p is not None]
    _output(session, *pre_inputs)
    for inp in pre_inputs:
        if inp.is_relative_to(session / BUILD):
            raise ValueError("构建目录与只读输入重叠")
    if second_dir is not None:
        _output(second_dir, *(p for p in (baseline, official) if p is not None))
    for name in REPORTS:
        _member(session, name)
    prepare_workers(runner=runner)

    ran_gate1 = baseline is None
    if ran_gate1:
        session.mkdir(parents=True, exist_ok=True)
        backup_out = _next_evidence_dir(session, "backup_primary")
        g1_args = [
            "--live", "--full-73", "--confirm-battery-over-50", "--confirm-firmware", "2.01",
            "--output-dir", backup_out,
        ]
        if second_dir is not None:
            g1_args.extend(["--second-backup-dir", second_dir])
        if official is not None:
            g1_args.extend(["--official-dir", official])
        # Gate 1 is read-only backup capture; strip live-unlock and pin variables.
        cmd = [sys.executable, "-B", str(ROOT / GATE1), *map(str, g1_args)]
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
        env.pop(UNLOCK, None)
        env.pop(PIN, None)
        res = (runner(cmd, env) if runner is not None else
               subprocess.run(cmd, env=env, cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace"))
        if res.returncode != 0:
            raise subprocess.CalledProcessError(res.returncode, Path(GATE1).name)
        baseline = _checked_dir(backup_out / "original", "基线目录")

    serial = _resolve_full_serial(session, baseline)
    if not serial:
        raise ValueError("实机模式需要非零的 64 位 A7C2_PINNED_SERIAL_SHA256（来自 gate1_manifest.json 或环境变量）")

    state = _new_session(session, baseline, official)
    state["mode"] = "live"
    state["serial_pinned"] = True
    state["serial_pin_prefix"] = serial[:12]
    _save(session, state, "prepare_workers", done=True)
    report = _preflight(session, state, baseline, official_args, runner)
    if report is None:
        return {**_result(state, "conflict_blocked", "备份缺失或存在冲突，已阻止构建与写入。", 2),
                "usb_enumerated": ran_gate1}
    _build(session, state, baseline, official_args, profile, False, report, runner)
    uni = session / BUILD
    g2_out = _next_evidence_dir(session, "gate2_install")
    state["artifacts"]["gate2_install"] = g2_out.name
    _save(session, state, "gate2_install_pending")
    g2_args = [
        "--live", "--op", "install", "--universal-dir", uni, "--guard-abi", "v2",
        "--confirm-gate2-m3-only", "--confirm-battery-over-50",
        "--confirm-firmware", "2.01", "--i-understand-hardware-risks",
        "--output-dir", g2_out,
    ]
    _child(GATE2, g2_args, runner, live_serial=serial)
    _save(session, state, "awaiting_reboot_after_guard_install", done=True)
    return {**_result(
        state, "AWAITING_COLD_REBOOT",
        "Gate 2 v2 早启守卫（aspect_tx_shim.elf）已安装。" + _cold_reboot_hint(),
    ), "usb_enumerated": True}


def run_inject(session_dir, *, baseline_dir=None, second_backup_dir=None, official_dir=None,
               profile="auto", live=False, confirm_battery_over_50=False, confirm_firmware=None,
               confirm_hardware_risks=False, skip_shim=False, runner=None) -> dict:
    """Checkpoint an offline stock/custom build or run the resumable v2 live injection workflow."""
    _offline_only(live, confirm_battery_over_50, confirm_firmware, confirm_hardware_risks)
    from aspect6.config.offline_paths import VALID_PROFILES

    if profile not in ("auto", *VALID_PROFILES):
        raise ValueError("不支持的构建配置")
    session = _checked_dir(session_dir, "会话目录")
    state_existed = _state_exists(session)
    previous = _load(session)
    baseline = _baseline(session, baseline_dir, previous)
    official = _checked_dir(official_dir, "官方参考目录") if official_dir is not None else None
    if live:
        return _run_inject_live(session, previous, state_existed, baseline, second_backup_dir,
                                official, profile, skip_shim, runner)
    if previous["mode"] != "dry_run":
        raise RuntimeError("禁止离线演练覆盖实机会话")
    if baseline is None and previous["external_baseline"]:
        return _result(previous, "DRY_RUN_AWAITING_BASELINE",
                       "上次使用外部备份，未保存其绝对路径。请补充 --baseline-dir 继续，原断点已保留。")
    official_args = ["--official-dir", official] if official else []
    state = _new_session(session, baseline, official)
    prepare_workers(runner=runner)
    _save(session, state, "prepare_workers", done=True)
    if baseline is None:
        _child(GATE1, ["--dry-run"], runner)
        _save(session, state, "awaiting_baseline")
        return _result(state, "DRY_RUN_AWAITING_BASELINE",
                       "未连接相机。请用 --baseline-dir 指定已有完整备份的 original 目录，保留同一会话目录再运行。")
    report = _preflight(session, state, baseline, official_args, runner)
    if report is None:
        return _result(state, "conflict_blocked", "备份缺失或存在冲突。请核对六个核心文件、68 个语言文件及预检报告。", 2)
    _build(session, state, baseline, official_args, profile, skip_shim, report, runner)
    if skip_shim:
        state["skipped_checks"] = ["gate2_dry_run", "gate3_dry_run"]
        _save(session, state, "dry_run_build_only")
        return _result(state, "DRY_RUN_BUILD_ONLY", "73/73 双向校验通过。未构建 shim，已跳过依赖它的两项检查。")
    _dry_gates(session, baseline, runner, state=state)
    _save(session, state, "dry_run_complete")
    return _result(state, "DRY_RUN_PASS", "73/73 双向校验及两项离线检查通过，未连接相机。")


def run_rollback(session_dir, *, live=False, confirm_battery_over_50=False, confirm_firmware=None,
                 confirm_hardware_risks=False, baseline_dir=None, runner=None) -> dict:
    """Validate rollback offline or run the resumable 2-step v2 rollback & guard uninstall workflow."""
    _offline_only(live, confirm_battery_over_50, confirm_firmware, confirm_hardware_risks)
    session = _checked_dir(session_dir, "会话目录")
    state_existed = _state_exists(session)
    state = _load(session)
    if state["stage"] == "conflict_blocked":
        return _result(state, "conflict_blocked", "当前会话预检失败，不能使用旧构建进行回滚演练。", 2)
    baseline = _baseline(session, baseline_dir, state)
    if live:
        if state["mode"] != "live":
            raise RuntimeError("禁止对非实机会话执行实机回滚")
        if state["stage"] not in (
            "universal_build",
            "gate2_install_pending",
            "awaiting_reboot_after_guard_install",
            "awaiting_reboot_after_stage_apply",
            "completed",
            "awaiting_reboot_after_stage_rollback",
        ):
            raise RuntimeError(f"当前阶段 {state['stage']!r} 不可执行实机回滚")
        if baseline is None or not _has_baseline(baseline):
            raise ValueError("实机回滚请用 --baseline-dir 指定完整 73 文件备份")
        serial = _resolve_full_serial(session, baseline)
        if not serial:
            raise ValueError("实机回滚需要非零的 64 位 A7C2_PINNED_SERIAL_SHA256")
        _check_serial_continuity(state, serial)
        uni = session / BUILD
        if state["stage"] in ("universal_build", "gate2_install_pending", "awaiting_reboot_after_guard_install"):
            g2_common = [
                "--live", "--universal-dir", uni, "--guard-abi", "v2",
                "--confirm-gate2-m3-only", "--confirm-battery-over-50",
                "--confirm-firmware", "2.01", "--i-understand-hardware-risks",
            ]
            st_out = _next_evidence_dir(session, "gate2_recovery_status")
            state["artifacts"]["gate2_recovery_status"] = st_out.name
            _save(session, state, state["stage"])
            _child(GATE2, [*g2_common, "--op", "status", "--output-dir", st_out],
                   runner, live_serial=serial)
            g_state = _m3_guard_state(session, st_out.name, state.get("tx_generation"))
            if g_state == "absent":
                _save(session, state, "rolled_back_clean", done=True)
                return {**_result(
                    state, "ROLLED_BACK_CLEAN",
                    "检测到 Gate 2 守卫尚未安装（bootin.real.elf 与 GuardState 均不存在），无需卸载，已安全结束。",
                ), "usb_enumerated": True}
            if g_state != "installed":
                raise RuntimeError("检测到不明守卫状态，已拒绝盲目卸载；请保留 gate2_recovery_status 报告人工核查")
            uninstall_out = _next_evidence_dir(session, "gate2_uninstall")
            state["artifacts"]["gate2_uninstall"] = uninstall_out.name
            _save(session, state, state["stage"])
            _child(GATE2, [*g2_common, "--op", "uninstall", "--output-dir", uninstall_out],
                   runner, live_serial=serial)
            _save(session, state, "rolled_back_clean", done=True)
            return {**_result(
                state, "ROLLED_BACK_CLEAN",
                "尚未排队 Aspect6 目标修改；v2 守卫已卸载并恢复原厂 bootin.elf。",
            ), "usb_enumerated": True}
        g3_common = [
            "--live", "--universal-dir", uni, "--guard-abi", "v2",
            "--baseline-dir", baseline,
            "--confirm-gate2-passed", "--confirm-battery-over-50",
            "--confirm-firmware", "2.01", "--i-understand-hardware-risks",
        ]
        if state["stage"] == "awaiting_reboot_after_stage_rollback":
            status_out = _next_evidence_dir(session, "gate3_post_rollback_status")
            state["artifacts"]["gate3_post_rollback_status"] = status_out.name
            _save(session, state, state["stage"])
            _child(GATE3, [*g3_common, "--op", "status", "--output-dir", status_out],
                   runner, live_serial=serial)
            verified, phase = _verify_status_evidence(session, state, status_out.name, "rolled_back")
            if not verified:
                raise RuntimeError(f"回滚冷启尚未完成：当前 GuardState phase={phase!r} 或代次不匹配")
            uninstall_out = _next_evidence_dir(session, "gate2_uninstall")
            state["artifacts"]["gate2_uninstall"] = uninstall_out.name
            _save(session, state, state["stage"])
            g2_args = [
                "--live", "--op", "uninstall", "--universal-dir", uni, "--guard-abi", "v2",
                "--confirm-gate2-m3-only", "--confirm-battery-over-50",
                "--confirm-firmware", "2.01", "--i-understand-hardware-risks",
                "--output-dir", uninstall_out,
            ]
            _child(GATE2, g2_args, runner, live_serial=serial)
            _save(session, state, "rolled_back_clean", done=True)
            return {**_result(
                state, "ROLLED_BACK_CLEAN",
                "v2 守卫已确认 TX_ROLLED_BACK 并卸载，原厂 bootin.elf 已恢复（如需逐文件复核全部 73 目标，请再运行 Gate 1 只读对比）。",
            ), "usb_enumerated": True}
        stage_rb_out = _next_evidence_dir(session, "gate3_stage_rollback")
        state["artifacts"]["gate3_stage_rollback"] = stage_rb_out.name
        _child(GATE3, [*g3_common, "--op", "stage-rollback", "--output-dir", stage_rb_out],
               runner, live_serial=serial)
        _save(session, state, "awaiting_reboot_after_stage_rollback", done=True)
        return {**_result(
            state, "AWAITING_COLD_REBOOT",
            "已暂存同代 rollback.ard1 并锁存 TX_RECOVERING。" + _cold_reboot_hint(),
        ), "usb_enumerated": True}
    if state_existed and state["mode"] != "dry_run":
        raise RuntimeError("禁止离线回滚演练复用实机会话")
    if baseline is None or not _has_baseline(baseline):
        raise ValueError("请用 --baseline-dir 指定完整备份")
    summary = _json(_member(session, SUMMARY))
    verified = _verified_summary(summary)
    if not summary.get("shim") or state.get("tx_generation") not in (None, verified["tx_generation"]):
        raise RuntimeError("缺少 shim 或会话与构建代次不符")
    _dry_gates(session, baseline, runner)
    return _result(verified, "DRY_RUN_ROLLBACK_PASS", "回滚离线检查通过，未连接相机。")


_HOME = re.compile(r"""(?i)(?:[a-z]:)?(?:\\{1,2}|/)+(?:(?:users|home)(?:\\{1,2}|/)+[^\\/\r\n"'\x60]+|local_home)""")
_SERIAL = re.compile(r"(?i)(?:^|_)serial(?:_(?:sha256|pin_prefix|number|id))?$")
_FIELD = re.compile(
    r"""(?i)(\b(?:[a-z0-9_]*_)?serial(?:_(?:sha256|pin_prefix|number|id))?[\\'"\x60*]*\s*[:=]\s*)"""
    r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60[^\x60]*\x60|[^\r\n,}]+)"""
)


def _clean_text(text: str) -> str:
    text = _HOME.sub("[home]", text)
    text = _FIELD.sub(r"\1[redacted]", text)
    # A digest can be repeated without its label in Markdown or nested diagnostics.
    text = re.sub(r"[a-fA-F0-9]{64}", "[digest]", text)
    username = Path.home().name
    if username:
        text = re.sub(r"(?<!\w)" + re.escape(username) + r"(?!\w)", "[user]", text, flags=re.I)
    return text


def _scrub(value):
    if isinstance(value, dict):
        return {_clean_text(k): "[redacted]" if _SERIAL.search(k) else _scrub(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return _clean_text(value) if isinstance(value, str) else value


def _diagnostic_json(data: dict) -> str:
    return json.dumps(_scrub(data), ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def _report_text(path: Path) -> str:
    if path.suffix == ".json":
        return _diagnostic_json(_json(path))
    text = path.read_text(encoding="utf-8")
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
        raise ValueError(f"{path.name} 含二进制内容，已中止导出")
    return _clean_text(text)


def export_diagnostics(session_dir: Path, out_zip: Path) -> dict:
    """Export an allowlist of sanitized UTF-8 reports, never a directory tree."""
    from aspect6.config.offline_paths import write_output
    from guard.gate1.tools.usb_transport import diagnose_host_environment

    session = _checked_dir(session_dir, "会话目录", must_exist=True)
    dest = Path(out_zip)
    if dest.suffix.lower() != ".zip" or dest.is_symlink():
        raise ValueError("输出必须是独立的 .zip 文件")
    dest = dest.resolve()
    _output(dest, session / "backup_primary", session / "backup_secondary")
    data = io.BytesIO()
    with ZipFile(data, "w", compression=ZIP_DEFLATED) as archive:
        for name in REPORTS:
            path = _member(session, name)
            if path.is_file():
                archive.writestr(name, _report_text(path).encode("utf-8"))
        doctor = {**diagnose_host_environment(), "live_device_enabled": ASPECT6_LIVE_DEVICE_ENABLED}
        archive.writestr("doctor.json", _diagnostic_json(doctor).encode("utf-8"))
        files = archive.namelist()
    dest.parent.mkdir(parents=True, exist_ok=True)
    write_output(dest, data.getvalue())
    return {"status": "DIAGNOSTICS_EXPORTED", "files": files, "usb_enumerated": False, "exit_code": 0}
