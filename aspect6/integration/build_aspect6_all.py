#!/usr/bin/env python3
"""Aspect6 Track 6: integrate all patched layers into one 73-file bundle (pure offline).

Stages AP/CP/AVCAM/MPR/image/68 string UXC outputs under aspect6/out/fs/<camera path>,
cross-checks every input against the 2026-11-23 live baseline, verifies custom-look
preservation, computes the forward surgical write delta, packs the ARD1 rollback
package (patched -> live), host-applies it to a scratch copy and verifies 73/73 SHA-256s.

ASPECT6_LIVE_DEVICE_ENABLED is hard-locked False: nothing here talks to a camera/USB.
"""
from __future__ import annotations

import argparse
import filecmp
import fcntl
import os
import hashlib
import json
import re
from pathlib import Path
import shutil
import sys
import tempfile

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

ASPECT6_LIVE_DEVICE_ENABLED = False

WORKSPACE = Path(__file__).resolve().parents[2]
ASPECT6 = WORKSPACE / "aspect6"
sys.path.insert(0, str(WORKSPACE / "guard/tools"))
import ard_tool as at  # noqa: E402
import aspect_transaction as tx  # noqa: E402

sys.path.insert(0, str(ASPECT6 / "config"))
from offline_paths import check_output, load_spec, validate_language_table  # noqa: E402

SPEC = load_spec()
LIVE_DIR = Path(SPEC["paths"]["live_baseline_dir"])
OUT_DIR = ASPECT6 / "out"
FS_DIR = OUT_DIR / "fs"
ARD_PATH = OUT_DIR / "rollback_aspect6_offline_v2.ard1"
FORWARD_PATH = OUT_DIR / "forward_aspect6_offline_v2.ard1"
MASTER_MANIFEST = OUT_DIR / "aspect6_master_manifest.json"
BUDGET = 1024 * 1024  # < 1 MiB, strict
RETIRED_OUTPUTS = tuple(f"{side}_aspect6_live_20261123.{ext}"
                        for side, ext in (("forward", "afd1"), ("forward", "ard1"), ("rollback", "ard1")))
# Ensure v4/v5 -> v6 upgrade and rollback cover all v4/v5 modified av-cam spans (incl. 0x1f38a8..0x1f38d0).
AVCAM_LEGACY_WIPE_SPANS: tuple[tuple[int, int], ...] = (
    (0x000200, 368),
    (0x1F38A8, 40),
    (0x205E68, 4),
    (0x206000, 4),
)
# Ensure v6/v7/v8 -> v9 active upgrade restores legacy Hook 11 (0x03548848) and v8 Hook 41 (0x03681c0c).
AP_LEGACY_WIPE_SPANS: tuple[tuple[int, int], ...] = (
    (0x03548848, 4),
    (0x03681C0C, 4),
)


def target_force_spans(target: str) -> tuple[tuple[int, int], ...]:
    if target == "/system/av-cam.bin":
        return AVCAM_LEGACY_WIPE_SPANS
    if target == "/usr/lib/appFw.so":
        return AP_LEGACY_WIPE_SPANS
    return ()


def _document(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _gate1_manifest() -> dict:
    manifest_path = LIVE_DIR.parent / "gate1_manifest.json"
    if not manifest_path.is_file():
        raise ValueError("Missing Gate 1 identity manifest: a stock-only build is unsupported")
    manifest = _document(manifest_path)
    identity = manifest["identity"]
    camera = SPEC["camera"]
    for actual, expected in (
        (identity["model"], camera["model"]),
        (manifest["firmware_version_confirmed"], camera["firmware_version"]),
        (identity["version"], camera["internal_version"]),
        (identity["region"], camera["region"]),
    ):
        if actual != expected:
            raise ValueError("Unsupported Gate 1 model, firmware, internal build or region")
    if not re.fullmatch(r"[0-9a-f]{64}", identity["serial_sha256"]):
        raise ValueError("Invalid Gate 1 body fingerprint")
    return manifest


def sha256_path(p: Path) -> str:
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def md5_path(p: Path) -> str:
    with p.open("rb") as f:
        return hashlib.file_digest(f, "md5").hexdigest()


def file_plan() -> list[dict]:
    """Return the 73 (camera_path, live_path, patched_path, expected live size/sha, layer).

    Ordering invariant (R2):
      1. Pre-Linux images (/cp/cpapp-b.bin, /system/av-cam.bin) — unmapped in Linux VFS
      2. 68 /usr/share/app/string_*.uxc (pure tail append + empty-slot pointers) & image_00_32_IPSX.uxc
      3. Live shared libraries (/usr/lib/libmpr.so at index 71, /usr/lib/appFw.so at index 72 last)
         to minimize the page-cache exposure window for running PID 519 im.elf.
    """
    uxc_live = _gate1_manifest()["phase_a_backups"]["uxc_files"]
    validate_language_table(SPEC, uxc_live)
    cp_man = _document(ASPECT6 / "cp/out/cp_patch_manifest.json")
    av_man = _document(ASPECT6 / "avcam/out/avcam_patch_manifest.json")
    mpr_man = _document(ASPECT6 / "mpr/out/mpr_patch_manifest.json")
    ap_man = _document(ASPECT6 / "ap/out/ap_patch_manifest.json")
    res_man = _document(ASPECT6 / "resources/out/resources_manifest.json")
    lbh = SPEC["live_baseline_hashes"]
    pre_linux = [
        {"layer": "cp", "target": "/cp/cpapp-b.bin", "live": LIVE_DIR / "cpapp-b.bin",
         "patched": ASPECT6 / "cp/out/cpapp-b.bin", "patched_sha256": cp_man["output_binary"]["sha256"]},
        {"layer": "avcam", "target": "/system/av-cam.bin", "live": LIVE_DIR / "av-cam.bin",
         "patched": ASPECT6 / "avcam/out/av-cam.bin", "patched_sha256": av_man["output_binary"]["sha256"]},
    ]
    for p in pre_linux:
        p["live_size"] = lbh[p["target"]]["size"]
        p["live_sha256"] = lbh[p["target"]]["sha256"]

    res_files = res_man["string_uxc"]["files"]
    if set(uxc_live) != set(res_files):
        raise ValueError("Mismatched Gate 1 and resource language tables")
    string_uxc_entries = []
    for name in sorted(uxc_live):
        string_uxc_entries.append({
            "layer": "resources_string",
            "target": f"/usr/share/app/{name}",
            "live": LIVE_DIR / "uxc" / name,
            "patched": ASPECT6 / "resources/out/uxc" / name,
            "patched_sha256": res_files[name]["output_sha256"],
            "live_size": uxc_live[name]["bytes"],
            "live_sha256": uxc_live[name]["sha256"],
        })

    tail_entries = [
        {"layer": "resources_image", "target": "/usr/share/app/image_00_32_IPSX.uxc",
         "live": LIVE_DIR / "image_00_32_IPSX.uxc",
         "patched": ASPECT6 / "resources/out/image_00_32_IPSX.uxc",
         "patched_sha256": res_man["image_00_32_IPSX"]["output_sha256"]},
        {"layer": "mpr", "target": "/usr/lib/libmpr.so", "live": LIVE_DIR / "libmpr.so",
         "patched": ASPECT6 / "mpr/out/libmpr.so", "patched_sha256": mpr_man["output_binary"]["sha256"]},
        {"layer": "ap", "target": "/usr/lib/appFw.so", "live": LIVE_DIR / "appFw.so",
         "patched": ASPECT6 / "ap/out/appFw.so", "patched_sha256": ap_man["output_binary"]["sha256"]},
    ]
    for p in tail_entries:
        p["live_size"] = lbh[p["target"]]["size"]
        p["live_sha256"] = lbh[p["target"]]["sha256"]

    plan = pre_linux + string_uxc_entries + tail_entries
    assert len(plan) == 73
    assert plan[-2]["target"] == "/usr/lib/libmpr.so"
    assert plan[-1]["target"] == "/usr/lib/appFw.so"
    return plan


def verify_custom_looks(staged: dict[str, Path]) -> dict:
    ap_re = _document(ASPECT6 / "ap/re/ap_a7c2_201_map.json")
    cp_re = _document(ASPECT6 / "cp/re/cp_a7c2_201_map.json")
    res_man = _document(ASPECT6 / "resources/out/resources_manifest.json")
    out: dict = {}
    # AP: 38 spans byte-identical to live (live == user's custom-look appFw.so)
    ap_live = (LIVE_DIR / "appFw.so").read_bytes()
    ap_mod = staged["/usr/lib/appFw.so"].read_bytes()
    spans = ap_re["custom_look_preservation"]["spans"]
    bad = [s for s in spans if ap_live[int(s["off_start"], 16):int(s["off_end"], 16)]
           != ap_mod[int(s["off_start"], 16):int(s["off_end"], 16)]]
    out["ap"] = {"spans": len(spans), "identical": len(spans) - len(bad)}
    assert not bad, f"AP custom-look spans changed: {bad[:3]}"
    del ap_live, ap_mod

    cp_live = (LIVE_DIR / "cpapp-b.bin").read_bytes()
    cp_mod = staged["/cp/cpapp-b.bin"].read_bytes()
    spans = cp_re["custom_look_preservation"]["spans"]
    bad = [s for s in spans if cp_live[int(s["off_start"], 16):int(s["off_end"], 16)]
           != cp_mod[int(s["off_start"], 16):int(s["off_end"], 16)]]
    out["cp"] = {"spans": len(spans), "identical": len(spans) - len(bad)}
    assert not bad, f"CP custom-look spans changed: {bad[:3]}"

    img = staged["/usr/share/app/image_00_32_IPSX.uxc"].read_bytes()
    recs = res_man["preserved_custom_looks"]["image_records"]
    ok = 0
    for key, r in recs.items():
        blob = img[r["payload_offset"]:r["payload_offset"] + r["bytes"]]
        assert hashlib.sha256(blob).hexdigest() == r["payload_sha256"], f"image record {key} changed"
        ok += 1
    out["image_records"] = {"records": len(recs), "identical": ok}
    out["resources_manifest_all_6_custom_looks_preserved"] = res_man["verification"]["all_6_custom_looks_preserved"]
    assert out["resources_manifest_all_6_custom_looks_preserved"] is True
    return out


def verify_cross_layer() -> dict:
    mpr_man = _document(ASPECT6 / "mpr/out/mpr_patch_manifest.json")
    ap_man = _document(ASPECT6 / "ap/out/ap_patch_manifest.json")
    res_man = _document(ASPECT6 / "resources/out/resources_manifest.json")
    ratios = SPEC["aspect_ratios"]
    assert [r["id"] for r in ratios] == [4, 5, 6, 7, 8, 9]
    assert [r["alias"] for r in ratios] == list(range(5632, 5638))
    assert [r["wire"] for r in ratios] == list(range(5, 11))
    pairs = sorted(tuple(p) for r in ratios for p in r["sizes_ff_apsc"])
    assert pairs == sorted(tuple(p) for p in SPEC["all_18_size_pairs"]) and len(pairs) == 18
    assert mpr_man["hooks"]["hook_b_playback_jpeg_layout"]["size_pairs_count"] == 18
    assert len(ap_man["hooks"]) == 45
    labels = [s["label"] for s in res_man["string_uxc"]["string_slots_inserted"]]
    assert labels == ["17:6", "65:24", "5:4", "7:6", "21:9", "2.35:1"]
    assert res_man["image_00_32_IPSX"]["new_records"] == 18
    return {"ratios": 6, "aliases": [5632, 5637], "cp_wires": [5, 10], "size_pairs": 18,
            "ap_hooks": len(ap_man["hooks"]), "string_labels": labels, "new_icon_records": 18}


def build() -> dict:
    assert ASPECT6_LIVE_DEVICE_ENABLED is False
    check_output(OUT_DIR, directory=True)
    if any(os.path.lexists(OUT_DIR / name) for name in RETIRED_OUTPUTS):
        raise ValueError("Historical ARD/AFD in candidate output; isolate the mixed generation first")
    plan = file_plan()
    assert len(plan) == 73
    assert len({p["target"] for p in plan}) == 73

    for p in plan:
        live, patched = Path(p["live"]), Path(p["patched"])
        assert live.stat().st_size == p["live_size"], f"live size mismatch {p['target']}"
        live_sha = sha256_path(live)
        assert live_sha == p["live_sha256"], f"live sha mismatch {p['target']}"
        mod_sha = sha256_path(patched)
        assert mod_sha == p["patched_sha256"], f"patched sha mismatch {p['target']}"
        assert mod_sha != live_sha, f"no change for {p['target']}"

    check_output(OUT_DIR, directory=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".building-", dir=OUT_DIR) as td:
        stage = Path(td)
        result = _build_generation(plan, stage)
        fd = os.open(OUT_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            _publish_generation(stage)
        finally:
            os.close(fd)
        return result


def _publish_generation(stage: Path) -> None:
    destinations = (FS_DIR, FORWARD_PATH, ARD_PATH, MASTER_MANIFEST)
    for dst in destinations:
        check_output(dst, directory=(dst == FS_DIR))
    previous = Path(tempfile.mkdtemp(prefix=".previous-", dir=OUT_DIR))
    saved = []
    installed = []
    try:
        for dst in destinations:
            if dst.exists():
                dst.replace(previous / dst.name)
                saved.append(dst)
            (stage / dst.name).replace(dst)
            installed.append(dst)
    except BaseException:
        # If rollback itself fails, leave the previous generation on disk.
        for dst in reversed(installed):
            dst.replace(stage / dst.name)
        for dst in reversed(saved):
            (previous / dst.name).replace(dst)
        previous.rmdir()
        raise
    try:
        shutil.rmtree(previous)
    except OSError as exc:
        print(f"Validated generation published, unable to remove prior copy {previous}: {exc}", file=sys.stderr)


def _build_generation(plan: list[dict], stage: Path) -> dict:
    fs_dir = stage / FS_DIR.name
    ard_path = stage / ARD_PATH.name
    forward_path = stage / FORWARD_PATH.name
    staged: dict[str, Path] = {}
    files_out = []
    total_forward = 0
    total_diff_bytes = 0
    for p in plan:
        live, patched = p["live"], p["patched"]
        live_sha, mod_sha = p["live_sha256"], p["patched_sha256"]
        dst = fs_dir / p["target"].lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(patched, dst)
        if sha256_path(dst) != mod_sha:
            raise ValueError(f"Staged file changed during copy: {p['target']}")
        staged[p["target"]] = dst

        # Forward write set: diff patched-vs-live (incl. legacy v5 wipe span + patched EOF tail)
        _, _, fwd_chunks = at.diff_chunks(dst, live, force_spans=target_force_spans(p["target"]))
        fwd = sum(len(d) for _, d in fwd_chunks)
        # Exact differing bytes in the common region + size growth
        a, b = live.read_bytes(), dst.read_bytes()
        common = min(len(a), len(b))
        diff_bytes = sum(1 for i, j in zip(memoryview(a)[:common], memoryview(b)[:common]) if i != j) \
            if len(a) < 4_000_000 else _fast_diff(a, b, common)
        growth = len(b) - len(a)
        total_forward += fwd
        total_diff_bytes += diff_bytes + max(0, growth)
        files_out.append({
            "layer": p["layer"],
            "target": p["target"],
            "live_size": len(a),
            "live_sha256": live_sha,
            "live_md5": hashlib.md5(a).hexdigest(),
            "patched_size": len(b),
            "patched_sha256": mod_sha,
            "patched_md5": hashlib.md5(b).hexdigest(),
            "size_delta": growth,
            "in_place_diff_bytes": diff_bytes,
            "forward_write_chunks": len(fwd_chunks),
            "forward_write_bytes": fwd,
        })
    assert total_forward < BUDGET, f"forward write delta {total_forward} >= 1 MiB"

    custom = verify_custom_looks(staged)
    cross = verify_cross_layer()

    specs = [
        at.ArdInputSpec(
            p["target"],
            Path(p["live"]),
            staged[p["target"]],
            entry_flags=(at.ARD_ENTRY_REQUIRES_REBOOT if p["target"] in at.PRE_LINUX_REBOOT_TARGETS else 0),
            force_spans=target_force_spans(p["target"]),
        )
        for p in plan
    ]
    ard_summary = at.pack_ard(specs, ard_path)
    ard_size = ard_path.stat().st_size
    assert ard_size == ard_summary["total_bytes"] and ard_size < BUDGET

    forward_summary = at.pack_ard(
        [at.ArdInputSpec(p["target"], staged[p["target"]], Path(p["live"]),
                         entry_flags=at.default_entry_flags(p["target"]),
                         force_spans=target_force_spans(p["target"])) for p in plan],
        forward_path,
    )
    transaction = tx.describe(forward_path.read_bytes(), ard_path.read_bytes())
    assert transaction["forward_payload"] == total_forward
    budget = tx.ledger(transaction)

    # Start at the actual private baseline. Verify both endpoints byte-for-byte
    # on scratch, independently of the guest's bounded streaming proof.
    with tempfile.TemporaryDirectory(prefix="aspect6_rb_") as td:
        root = Path(td)
        for p in plan:
            dst = root / p["target"].lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p["live"], dst)
        at.apply_ard_host(forward_path, root)
        for p in plan:
            assert filecmp.cmp(root / p["target"].lstrip("/"), staged[p["target"]], shallow=False)
        results = at.apply_ard_host(ard_path, root)
        restored = 0
        for p in plan:
            path = root / p["target"].lstrip("/")
            assert filecmp.cmp(path, p["live"], shallow=False)
            got = sha256_path(path)
            assert got == p["live_sha256"], f"host rollback mismatch {p['target']}"
            restored += 1
        statuses = sorted({r["status"] for r in results})

    manifest = {
        "schema": "a7c2_aspect6_master_manifest_v2_offline",
        "live_device_enabled": ASPECT6_LIVE_DEVICE_ENABLED,
        "camera": {**SPEC["camera"], "serial_sha256": _gate1_manifest()["identity"]["serial_sha256"]},
        "baseline": "backups/gate1_live_20261123_full_primary/original",
        "file_count": len(plan),
        "layers": {k: sum(1 for f in files_out if f["layer"] == k) for k in
                   ("ap", "cp", "avcam", "mpr", "resources_image", "resources_string")},
        "budget_bytes": BUDGET,
        "forward_write_bytes_total": total_forward,
        "exact_changed_bytes_total": total_diff_bytes,
        "transaction": {key: value for key, value in transaction.items() if key != "targets"},
        "logical_write_budget": budget,
        "forward_ard1": {
            "path": forward_path.name, "size_bytes": forward_summary["total_bytes"],
            "sha256": transaction["forward_sha256"], "files": len(forward_summary["files"]),
            "payload_crc32": forward_summary["payload_crc32"],
        },
        "rollback_ard1": {
            "path": ard_path.name,
            "size_bytes": ard_size,
            "sha256": sha256_path(ard_path),
            "payload_crc32": ard_summary["payload_crc32"],
            "files": len(ard_summary["files"]),
            "chunk_count_total": sum(f["chunk_count"] for f in ard_summary["files"]),
            "chunk_bytes_total": sum(f["chunk_bytes"] for f in ard_summary["files"]),
            "reboot_required_targets": sorted(
                f["target_path"] for f in ard_summary["files"] if f["entry_flags"] & at.ARD_ENTRY_REQUIRES_REBOOT
            ),
        },
        "host_rollback": {"restored_sha256_match": restored, "statuses": statuses},
        "host_byte_roundtrip_files": restored,
        "custom_look_preservation": custom,
        "cross_layer": cross,
        "files": files_out,
    }
    (stage / MASTER_MANIFEST.name).write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def _fast_diff(a: bytes, b: bytes, common: int) -> int:
    n = 0
    step = 1 << 20
    for off in range(0, common, step):
        x, y = a[off:min(off + step, common)], b[off:min(off + step, common)]
        if x != y:
            n += sum(1 for i, j in zip(x, y) if i != j)
    return n


def main() -> int:
    m = build()
    print(
        f"[OK] files={m['file_count']} layers={m['layers']} forward_write={m['forward_write_bytes_total']} B "
        f"exact_changed={m['exact_changed_bytes_total']} B ard1={m['rollback_ard1']['size_bytes']} B "
        f"ard1_sha256={m['rollback_ard1']['sha256']} host_rollback={m['host_rollback']['restored_sha256_match']}/73 "
        f"custom_looks={m['custom_look_preservation']}"
    )
    return 0


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    raise SystemExit(main())
