#!/usr/bin/env python3
"""Offline host manager & flash-budget validator for Aspect6 Track B Forward Applier.

Safety invariant: ASPECT6_LIVE_DEVICE_ENABLED is permanently hardcoded to False.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any

ASPECT6_LIVE_DEVICE_ENABLED = False

TOOLS_DIR = Path(__file__).resolve().parent
APPLIER_DIR = TOOLS_DIR.parent
ASPECT6_DIR = APPLIER_DIR.parent
PHASE1_ROOT = ASPECT6_DIR.parent

for _p in (
    TOOLS_DIR,
    ASPECT6_DIR / "integration",
    PHASE1_ROOT / "guard/tools",
    PHASE1_ROOT / "guard/m3/tools",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import applier_codec as ac  # noqa: E402
import ard_tool as at  # noqa: E402
import aspect_transaction as tx  # noqa: E402
import build_applier_worker as baw  # noqa: E402
import build_aspect6_all as b6  # noqa: E402
import m3_host_manager as m3hm  # noqa: E402
import offline_paths  # noqa: E402

FORWARD_AFD_PATH = ASPECT6_DIR / "out/forward_aspect6_offline_v2.afd1"
FORWARD_ARD_PATH = b6.FORWARD_PATH
MAX_WORKER_SO_BYTES = 32768
BUDGET_BYTES = 1024 * 1024  # < 1 MiB strict


def _refuse_if_live_disabled(live: bool) -> None:
    if live:
        raise RuntimeError("BLOCKED: ASPECT6_LIVE_DEVICE_ENABLED is False; offline bundle builder does not accept --live")


def verified_worker(worker_path: Path, manifest_path: Path) -> tuple[dict[str, Any], bytes]:
    doc = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    meta = doc.get("aspect6_apply_worker_so") if isinstance(doc, dict) else None
    if not isinstance(meta, dict):
        raise ValueError("applier manifest missing aspect6_apply_worker_so")
    size, sha = meta.get("bytes"), meta.get("sha256")
    if type(size) is not int or not 0 < size <= MAX_WORKER_SO_BYTES:
        raise ValueError("worker manifest bytes outside allowed range")
    if not isinstance(sha, str) or len(sha) != 64:
        raise ValueError("invalid worker manifest SHA-256")
    try:
        bytes.fromhex(sha)
    except ValueError as exc:
        raise ValueError("invalid worker manifest SHA-256") from exc
    if meta.get("dt_needed") != [] or meta.get("undef_syms") != [] or meta.get("rela_count") != 0:
        raise ValueError("worker manifest dependency, undefined-symbol, or relocation check failed")
    with Path(worker_path).open("rb") as stream:
        raw = stream.read(MAX_WORKER_SO_BYTES + 1)
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) != size or digest != sha.lower():
        raise ValueError("worker size or SHA-256 differs from build manifest")
    return {"path": str(worker_path), "bytes": size, "sha256": digest,
            "manifest": str(manifest_path), "dt_needed": [], "undef_syms": [], "rela_count": 0}, raw


def _check_identity(doc: dict, profile: str, baseline: Path) -> None:
    if (not isinstance(doc, dict) or doc.get("live_device_enabled") is not False
            or doc.get("file_count") != tx.FILES or doc.get("profile", b6.DEFAULT_PROFILE) != profile):
        raise ValueError("Invalid Aspect6 master manifest")
    camera = doc.get("camera")
    if (not isinstance(camera, dict) or camera.get("model") != "ILCE-7CM2"
            or camera.get("firmware_version") != "2.01"):
        raise ValueError("Unsupported camera in Aspect6 master manifest")
    manifest_serial = str(camera.get("serial_sha256", "")).lower()
    base_serial = b6._gate1_manifest(baseline, profile)["identity"]["serial_sha256"].lower()
    configured_pin = m3hm.PINNED_SERIAL_SHA256.lower()
    env_pin = os.environ.get("A7C2_PINNED_SERIAL_SHA256", "").lower()
    if not re.fullmatch("[0-9a-f]{64}", manifest_serial) or manifest_serial != base_serial:
        raise ValueError("Aspect6 master manifest serial pin mismatch")
    if configured_pin != "0" * 64 and configured_pin != env_pin and manifest_serial != configured_pin:
        raise ValueError("Aspect6 master manifest serial pin mismatch")
    if base_serial != "0" * 64 and env_pin and env_pin != "0" * 64 and manifest_serial != env_pin:
        raise ValueError("Aspect6 master manifest serial pin mismatch")


def check_master(forward: list[dict[str, Any]], ard: bytes, writes: int, path: Path,
                 profile: str, baseline: Path) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    _check_identity(doc, profile, baseline)
    rb, files = doc.get("rollback_ard1"), doc.get("files")
    if (not isinstance(rb, dict) or not isinstance(files, list)
            or len(files) != len(forward) or doc.get("forward_write_bytes_total") != writes
            or rb.get("size_bytes") != len(ard) or rb.get("sha256") != hashlib.sha256(ard).hexdigest()
            or rb.get("files") != len(forward)):
        raise ValueError("Aspect6 master manifest metadata or rollback mismatch")
    for item, fwd in zip(files, forward):
        if (not isinstance(item, dict) or item.get("target") != fwd["target_path"]
                or item.get("live_size") != fwd["expected_before_size"]
                or item.get("live_sha256") != fwd["expected_before_sha256"].hex()
                or item.get("patched_size") != fwd["target_after_size"]
                or item.get("patched_sha256") != fwd["expected_after_sha256"].hex()):
            raise ValueError(f"Aspect6 master manifest file mismatch: {fwd['target_path']}")
    return doc


def check_transaction(master: dict, transaction: dict, afd: bytes, profile: str) -> None:
    generation = transaction["generation"]
    if (master.get("profile") != profile or master.get("tx_generation") != generation
            or master.get("transaction") != {k: v for k, v in transaction.items() if k != "targets"}):
        raise ValueError("Aspect6 master or ARD tx_generation mismatch")
    for name, size, digest in (("forward_afd1", len(afd), hashlib.sha256(afd).hexdigest()),
                               ("forward_ard1", transaction["forward_bytes"], transaction["forward_sha256"])):
        record = master.get(name)
        if (not isinstance(record, dict) or record.get("size_bytes") != size or record.get("files") != tx.FILES
                or record.get("sha256") != digest):
            raise ValueError(f"Aspect6 master manifest {name} mismatch")


def resolve_baseline(profile: str, baseline_dir: Path | None) -> Path:
    config = offline_paths.get_profile_config(b6.SPEC, profile)
    if baseline_dir is None:
        default = config.get("default_baseline_dir")
        if profile == "custom_201" or not default:
            raise ValueError(f"{profile} requires --baseline-dir")
        baseline_dir = PHASE1_ROOT / os.environ.get("ASPECT6_DATA_ROOT", ".") / default
    return Path(baseline_dir).resolve(strict=True)


def baseline_sources(profile: str, root: Path, records: list[dict]) -> dict[str, Path]:
    """Authenticate all 73 target names before resolving local inputs, including alternate UXC layouts."""
    config = offline_paths.get_profile_config(b6.SPEC, profile)
    core = config["core_hashes"]
    bank = offline_paths.find_string_uxc_dir(root)
    sources = {key: root / Path(key).name for key in core if key != "/usr/bin/bootin.elf"}
    sources.update({f"/usr/share/app/{name}": bank / name for name in offline_paths.STRING_UXC_NAMES})
    if (not isinstance(records, list) or len(records) != tx.FILES
            or any(not isinstance(item, dict) or not isinstance(item.get("target"), str) for item in records)
            or {item["target"] for item in records} != sources.keys()):
        raise ValueError("Expected the supported 73-file profile")
    table = {}
    for item in records:
        target = item["target"]
        source = sources[target]
        if source.resolve(strict=True) != source or not source.is_file():
            raise ValueError(f"Invalid baseline file: {target}")
        size, sha = item["live_size"], item["live_sha256"]
        if source.stat().st_size != size:
            raise ValueError(f"Local baseline size mismatch: {target}")
        if target not in core:
            table[source.name] = {"bytes": size, "sha256": sha}
        elif config["strict_hash_match"] and core[target] != {"size": size, "sha256": sha}:
            raise ValueError(f"Unrecognized baseline: {target}")
    offline_paths.validate_language_table(b6.SPEC, table, profile)
    return sources


def worker_ledger(transaction: dict, worker_bytes: int) -> dict:
    """Replace the shim harness request with the actual v2 worker request and result."""
    ledger = tx.ledger(transaction, worker=worker_bytes)
    components = ledger["bytes_by_component"]
    components.update(request=ac.A6_REQ_V2_SIZE, worker_result=ac.A6_RES_SIZE)
    total = sum(components.values())
    if total >= BUDGET_BYTES:
        raise ValueError("Aspect6 v2 logical writes exceed the session limit")
    return {**ledger, "upper_bytes": total, "headroom_bytes": BUDGET_BYTES - total}


def build_live_forward_bundle(*, profile: str | None = None, baseline_dir: Path | None = None,
                              bundle_dir: Path | None = None) -> dict[str, Any]:
    """Build v2 offline AFD1/ARD1 bundle, verify < 1 MiB ledger & 73/73 roundtrip."""
    if not __debug__:
        raise RuntimeError("Optimized Python disables required bundle checks")
    assert ASPECT6_LIVE_DEVICE_ENABLED is False
    assert m3hm.M3_LIVE_DEVICE_ENABLED is False
    assert b6.ASPECT6_LIVE_DEVICE_ENABLED is False and b6.SPEC["live_device_enabled"] is False
    legacy = profile is None and baseline_dir is None and bundle_dir is None
    if profile not in (None, "auto", *offline_paths.VALID_PROFILES):
        raise ValueError("Unknown Aspect6 profile")
    if bundle_dir is None and profile not in (None, "auto", b6.DEFAULT_PROFILE):
        bundle_dir = ASPECT6_DIR / f"out_{profile}"
    directory = Path(bundle_dir) if bundle_dir is not None else b6.OUT_DIR
    manifest = json.loads((directory / b6.MASTER_MANIFEST.name).read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("Invalid Aspect6 master manifest")
    resolved = manifest.get("profile", b6.DEFAULT_PROFILE)
    if profile not in (None, "auto", resolved):
        raise ValueError("Requested profile differs from the master manifest")
    baseline = b6._baseline(resolved, None).resolve() if legacy else resolve_baseline(resolved, baseline_dir)
    _check_identity(manifest, resolved, baseline)
    b6.check_build_output(directory, baseline, allow_default=resolved == b6.DEFAULT_PROFILE)
    sources = baseline_sources(resolved, baseline, manifest["files"])
    plan = b6.file_plan() if legacy else manifest["files"]
    fs_dir = directory / "fs"
    afd_path = directory / FORWARD_AFD_PATH.name
    forward_path = directory / FORWARD_ARD_PATH.name
    ard_path = directory / b6.ARD_PATH.name
    for item in manifest["files"]:
        target = item["target"]
        patched = fs_dir / target.lstrip("/")
        if (not patched.resolve(strict=True).is_relative_to(directory.resolve()) or
                b6.sha256_path(sources[target]) != item["live_sha256"] or
                b6.sha256_path(patched) != item["patched_sha256"]):
            raise ValueError(f"Bundle endpoint mismatch: {target}")
    specs = [
        ac.AfdInputSpec(
            target_path=p["target"],
            before_path=sources[p["target"]],
            after_path=fs_dir / p["target"].lstrip("/"),
            entry_flags=at.default_entry_flags(p["target"]),
            force_spans=b6.target_force_spans(p["target"]),
        )
        for p in plan
    ]
    afd_summary = ac.pack_afd(specs, afd_path)
    afd_size = afd_path.stat().st_size
    afd_sha = b6.sha256_path(afd_path)

    forward_ard_specs = [
        at.ArdInputSpec(p.target_path, p.after_path, p.before_path, entry_flags=p.entry_flags,
                        force_spans=p.force_spans)
        for p in specs
    ]
    forward_ard_summary = at.pack_ard(forward_ard_specs, forward_path)
    forward_ard = at.parse_ard(forward_path.read_bytes())["files"]
    rollback_ard = at.parse_ard(ard_path.read_bytes())["files"]
    assert len(forward_ard) == len(rollback_ard) == len(manifest["files"]) == 73
    for fwd, rb, rec in zip(forward_ard, rollback_ard, manifest["files"]):
        assert fwd["target_path"] == rb["target_path"] == rec["target"]
        assert fwd["entry_flags"] == rb["entry_flags"]
        assert (fwd["orig_size"], fwd["orig_sha256"].hex()) == (rec["patched_size"], rec["patched_sha256"])
        assert (rb["orig_size"], rb["orig_sha256"].hex()) == (rec["live_size"], rec["live_sha256"])

    worker = (baw.build()["aspect6_apply_worker_so"] if legacy else
              verified_worker(baw.OUT_SO, baw.MANIFEST_JSON)[0])
    worker_bytes = worker["bytes"]
    ard_size = ard_path.stat().st_size
    v2_tx = tx.describe(forward_path.read_bytes(), ard_path.read_bytes())
    if not legacy:
        afd = afd_path.read_bytes()
        check_master(ac.parse_afd(afd)["files"], ard_path.read_bytes(), v2_tx["forward_payload"],
                     directory / b6.MASTER_MANIFEST.name, resolved, baseline)
        if "tx_generation" in manifest:
            check_transaction(manifest, v2_tx, afd, resolved)
    v2_budget = worker_ledger(v2_tx, worker_bytes)
    assert v2_budget["upper_bytes"] < BUDGET_BYTES, (
        f"v2 logical write budget exceeded < 1 MiB: {v2_budget['upper_bytes']} >= {BUDGET_BYTES}"
    )

    # Full single-session internal flash write budget accounting:
    # worker.so (/tmp/jiritsu, tmpfs/unlinked) + request + afd + staged ard + durable rollback.ard1
    # + 64B state + 73 target forward delta writes + result file.
    flash_breakdown = {
        "worker_so_bytes": worker_bytes,
        "request_bytes": ac.A6_REQ_SIZE,
        "forward_afd_bytes": afd_size,
        "staged_ard_bytes": ard_size,
        "durable_rollback_ard1_bytes": ard_size,
        "guard_state_bytes": 64,
        "forward_target_delta_writes_bytes": manifest["forward_write_bytes_total"],
        "result_bytes": ac.A6_RES_SIZE,
    }
    total_session_write = sum(flash_breakdown.values())
    assert total_session_write < BUDGET_BYTES, (
        f"Total deployment write budget exceeded < 1 MiB: {total_session_write} >= {BUDGET_BYTES}"
    )

    # Host forward-apply + ARD1 rollback roundtrip over a scratch copy of all 73 live baseline files
    with tempfile.TemporaryDirectory(prefix="a6_roundtrip_") as td:
        root = Path(td)
        for rec in manifest["files"]:
            rel = rec["target"].lstrip("/")
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(sources[rec["target"]], dst)

        fwd_res = ac.apply_afd_host(afd_path, root)
        assert len(fwd_res) == 73 and all(r["status"] == "applied" for r in fwd_res)
        for rec in manifest["files"]:
            assert b6.sha256_path(root / rec["target"].lstrip("/")) == rec["patched_sha256"]

        rb_res = at.apply_ard_host(ard_path, root)
        assert len(rb_res) == 73 and all(r["status"] == "restored" for r in rb_res)
        for rec in manifest["files"]:
            assert b6.sha256_path(root / rec["target"].lstrip("/")) == rec["live_sha256"]

        fwd_ard_res = at.apply_ard_host(forward_path, root)
        assert len(fwd_ard_res) == 73 and all(r["status"] == "restored" for r in fwd_ard_res)
        for rec in manifest["files"]:
            assert b6.sha256_path(root / rec["target"].lstrip("/")) == rec["patched_sha256"]
        rb_ard_res = at.apply_ard_host(ard_path, root)
        assert len(rb_ard_res) == 73 and all(r["status"] == "restored" for r in rb_ard_res)
        for rec in manifest["files"]:
            assert b6.sha256_path(root / rec["target"].lstrip("/")) == rec["live_sha256"]

    return {
        "profile": resolved,
        "afd_path": str(afd_path),
        "afd_size": afd_size,
        "afd_sha256": afd_sha,
        "afd_payload_crc32": afd_summary["payload_crc32"],
        "forward_ard_path": str(forward_path),
        "forward_ard_size": forward_path.stat().st_size,
        "forward_ard_sha256": b6.sha256_path(forward_path),
        "forward_ard_payload_crc32": forward_ard_summary["payload_crc32"],
        "host_ard_roundtrip_73_verified": True,
        "worker_so": worker,
        "ard_size": ard_size,
        "ard_sha256": b6.sha256_path(ard_path),
        "flash_breakdown_bytes": flash_breakdown,
        "historical_afd_path_write_estimate_bytes": total_session_write,
        "total_deployment_write_bytes": total_session_write,  # legacy AFD1 model only
        "v2_transaction": {k: v for k, v in v2_tx.items() if k != "targets"},
        "v2_logical_write_budget": v2_budget,
        "budget_model": "dual-ARD v2 ledger included in v2_logical_write_budget; legacy AFD1 kept for audit",
        "budget_bytes": BUDGET_BYTES,
        "host_roundtrip_73_verified": True,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Aspect6 Track B Offline Applier Host Manager")
    ap.add_argument("--live", action="store_true", help="Blocked permanently when ASPECT6_LIVE_DEVICE_ENABLED=False")
    ap.add_argument("--build-bundle", action="store_true", help="Build AFD1, worker.so, verify <1MiB budget & 73/73 roundtrip")
    args = ap.parse_args()
    _refuse_if_live_disabled(args.live)

    if not args.build_bundle:
        ap.print_help()
        return 0
    info = build_live_forward_bundle()
    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
