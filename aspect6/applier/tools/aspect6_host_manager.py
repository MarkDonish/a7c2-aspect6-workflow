#!/usr/bin/env python3
"""Offline host manager & flash-budget validator for Aspect6 Track B Forward Applier.

Safety invariant: ASPECT6_LIVE_DEVICE_ENABLED is permanently hardcoded to False.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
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

FORWARD_AFD_PATH = ASPECT6_DIR / "out/forward_aspect6_offline_v2.afd1"
FORWARD_ARD_PATH = b6.FORWARD_PATH
BUDGET_BYTES = 1024 * 1024  # < 1 MiB strict


def _refuse_if_live_disabled(live: bool) -> None:
    if live:
        raise RuntimeError("BLOCKED: ASPECT6_LIVE_DEVICE_ENABLED is False; offline bundle builder does not accept --live")


def build_live_forward_bundle() -> dict[str, Any]:
    """Build v2 offline AFD1/ARD1 bundle, verify < 1 MiB ledger & 73/73 roundtrip."""
    if not __debug__:
        raise RuntimeError("Optimized Python disables required bundle checks")
    assert ASPECT6_LIVE_DEVICE_ENABLED is False
    assert m3hm.M3_LIVE_DEVICE_ENABLED is False
    manifest = json.loads(b6.MASTER_MANIFEST.read_text(encoding="utf-8"))
    assert manifest["live_device_enabled"] is False and manifest["file_count"] == 73

    plan = b6.file_plan()
    specs = [
        ac.AfdInputSpec(
            target_path=p["target"],
            before_path=Path(p["live"]),
            after_path=b6.FS_DIR / p["target"].lstrip("/"),
            entry_flags=at.default_entry_flags(p["target"]),
            force_spans=b6.target_force_spans(p["target"]),
        )
        for p in plan
    ]
    afd_summary = ac.pack_afd(specs, FORWARD_AFD_PATH)
    afd_size = FORWARD_AFD_PATH.stat().st_size
    afd_sha = b6.sha256_path(FORWARD_AFD_PATH)

    forward_ard_specs = [
        at.ArdInputSpec(p["target"], b6.FS_DIR / p["target"].lstrip("/"), Path(p["live"]),
                        entry_flags=at.default_entry_flags(p["target"]),
                        force_spans=b6.target_force_spans(p["target"]))
        for p in plan
    ]
    forward_ard_summary = at.pack_ard(forward_ard_specs, FORWARD_ARD_PATH)
    forward_ard = at.parse_ard(FORWARD_ARD_PATH.read_bytes())["files"]
    rollback_ard = at.parse_ard(b6.ARD_PATH.read_bytes())["files"]
    assert len(forward_ard) == len(rollback_ard) == len(manifest["files"]) == 73
    for fwd, rb, rec in zip(forward_ard, rollback_ard, manifest["files"]):
        assert fwd["target_path"] == rb["target_path"] == rec["target"]
        assert fwd["entry_flags"] == rb["entry_flags"]
        assert (fwd["orig_size"], fwd["orig_sha256"].hex()) == (rec["patched_size"], rec["patched_sha256"])
        assert (rb["orig_size"], rb["orig_sha256"].hex()) == (rec["live_size"], rec["live_sha256"])

    worker_build = baw.build()
    worker_bytes = worker_build["aspect6_apply_worker_so"]["bytes"]
    ard_size = b6.ARD_PATH.stat().st_size
    v2_tx = tx.describe(FORWARD_ARD_PATH.read_bytes(), b6.ARD_PATH.read_bytes())
    v2_budget = tx.ledger(v2_tx, worker=worker_bytes)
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
            live_src = (b6.LIVE_DIR / "uxc" / Path(rel).name) if rec["layer"] == "resources_string" else (b6.LIVE_DIR / Path(rel).name)
            shutil.copyfile(live_src, dst)

        fwd_res = ac.apply_afd_host(FORWARD_AFD_PATH, root)
        assert len(fwd_res) == 73 and all(r["status"] == "applied" for r in fwd_res)
        for rec in manifest["files"]:
            assert b6.sha256_path(root / rec["target"].lstrip("/")) == rec["patched_sha256"]

        rb_res = at.apply_ard_host(b6.ARD_PATH, root)
        assert len(rb_res) == 73 and all(r["status"] == "restored" for r in rb_res)
        for rec in manifest["files"]:
            assert b6.sha256_path(root / rec["target"].lstrip("/")) == rec["live_sha256"]

        fwd_ard_res = at.apply_ard_host(FORWARD_ARD_PATH, root)
        assert len(fwd_ard_res) == 73 and all(r["status"] == "restored" for r in fwd_ard_res)
        for rec in manifest["files"]:
            assert b6.sha256_path(root / rec["target"].lstrip("/")) == rec["patched_sha256"]
        rb_ard_res = at.apply_ard_host(b6.ARD_PATH, root)
        assert len(rb_ard_res) == 73 and all(r["status"] == "restored" for r in rb_ard_res)
        for rec in manifest["files"]:
            assert b6.sha256_path(root / rec["target"].lstrip("/")) == rec["live_sha256"]

    return {
        "afd_path": str(FORWARD_AFD_PATH),
        "afd_size": afd_size,
        "afd_sha256": afd_sha,
        "afd_payload_crc32": afd_summary["payload_crc32"],
        "forward_ard_path": str(FORWARD_ARD_PATH),
        "forward_ard_size": FORWARD_ARD_PATH.stat().st_size,
        "forward_ard_sha256": b6.sha256_path(FORWARD_ARD_PATH),
        "forward_ard_payload_crc32": forward_ard_summary["payload_crc32"],
        "host_ard_roundtrip_73_verified": True,
        "worker_so": worker_build["aspect6_apply_worker_so"],
        "ard_size": ard_size,
        "ard_sha256": b6.sha256_path(b6.ARD_PATH),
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
