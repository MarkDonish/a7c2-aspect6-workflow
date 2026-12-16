#!/usr/bin/env python3
"""Aspect6 Track 6: integrate all patched layers into one 73-file bundle (pure offline).

Stage five layers, check preservation against the selected baseline and prove
both directions of the 73-file transaction on a private host copy.

ASPECT6_LIVE_DEVICE_ENABLED is hard-locked False: nothing here talks to a camera/USB.
"""
from __future__ import annotations

import argparse
import filecmp
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import json
import os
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
from offline_paths import (  # noqa: E402
    STRING_UXC_NAMES, VALID_PROFILES, check_output, find_string_uxc_dir,
    get_profile_config, load_spec, validate_language_table,
)
sys.path.insert(0, str(WORKSPACE))
from aspect6.applier.tools import applier_codec as ac  # noqa: E402

SPEC = load_spec()
DEFAULT_PROFILE = "dev_custom_looks_201"
LAYERS = ("ap", "cp", "avcam", "mpr", "resources")
LIVE_DIR = Path(SPEC["paths"]["live_baseline_dir"])
OUT_DIR = ASPECT6 / "out"
FS_DIR = OUT_DIR / "fs"
ARD_PATH = OUT_DIR / "rollback_aspect6_offline_v2.ard1"
FORWARD_PATH = OUT_DIR / "forward_aspect6_offline_v2.ard1"
AFD_PATH = OUT_DIR / "forward_aspect6_offline_v2.afd1"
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


def _gate1_manifest(baseline_dir: Path | None = None, profile: str = DEFAULT_PROFILE) -> dict:
    manifest_path = (baseline_dir or LIVE_DIR).parent / "gate1_manifest.json"
    camera = SPEC["camera"]
    if profile != DEFAULT_PROFILE:
        manifest = _document(manifest_path) if manifest_path.is_file() else {}
        if not isinstance(manifest, dict) or not isinstance(manifest.get("identity", {}), dict):
            raise ValueError("Invalid Gate 1 identity metadata")
        identity = manifest.get("identity", {})
        if (identity.get("model", camera["model"]) != camera["model"]
                or manifest.get("firmware_version_confirmed", camera["firmware_version"]) != camera["firmware_version"]
                or identity.get("version", camera["internal_version"]) not in
                (camera["internal_version"], camera["firmware_version"])):
            raise ValueError("Unsupported Gate 1 model or firmware")
        serial = identity.get("serial_sha256", "0" * 64)
        region = identity.get("region", camera["region"])
        if (not isinstance(serial, str) or not re.fullmatch(r"[0-9a-f]{64}", serial)
                or not isinstance(region, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", region)):
            raise ValueError("Invalid Gate 1 body fingerprint or region")
        return {"identity": {"serial_sha256": serial, "region": region}}
    if not manifest_path.is_file():
        raise ValueError("Missing Gate 1 identity manifest for the development profile")
    manifest = _document(manifest_path)
    identity = manifest["identity"]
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


def _baseline(profile: str, baseline_dir: Path | None) -> Path:
    config = get_profile_config(SPEC, profile)
    if baseline_dir is not None:
        return baseline_dir
    if profile == DEFAULT_PROFILE:
        return LIVE_DIR
    return WORKSPACE / os.environ.get("ASPECT6_DATA_ROOT", ".") / config["default_baseline_dir"]


def _layer_dirs(profile: str, **overrides) -> dict[str, Path]:
    paths = {}
    for key in LAYERS:
        name = "out" if profile == DEFAULT_PROFILE or key in ("avcam", "mpr") else f"out_{profile}"
        paths[key] = overrides.get(key) or ASPECT6 / key / name
    return paths


def _layer_manifests(layers: dict[str, Path], profile: str) -> dict:
    manifests = {}
    for key, directory in layers.items():
        filename = "resources_manifest.json" if key == "resources" else f"{key}_patch_manifest.json"
        data = _document(directory / filename)
        if data.get("profile", profile) != profile or data.get("live_device_enabled", False) is not False:
            raise ValueError(f"Unexpected profile or live-device setting in {filename}")
        manifests[key] = data
    return manifests


def _language_inputs(root: Path, profile: str) -> tuple[Path, dict]:
    gate = _gate1_manifest(root, profile)
    directory = find_string_uxc_dir(root)
    if profile == DEFAULT_PROFILE:
        table = gate["phase_a_backups"]["uxc_files"]
    else:
        table = {name: {"bytes": (directory / name).stat().st_size, "sha256": sha256_path(directory / name)}
                 for name in sorted(STRING_UXC_NAMES)}
    validate_language_table(SPEC, table, profile=profile)
    return directory, table


def _core_inputs(root: Path, profile: str, layers: dict[str, Path], official_dir: Path | None) -> dict:
    config = get_profile_config(SPEC, profile)
    core = config["core_hashes"]
    if not config["strict_hash_match"]:
        from aspect6.tools.preflight_baseline import run_preflight

        checked = run_preflight(root, official_dir=official_dir)
        if checked["conflicts"] or checked["target_count"] != 73:
            raise ValueError(f"Custom baseline structural check failed: {checked['conflicts'][:1]}")
        core = checked["core_hashes"]
        for side in ("ap", "cp"):
            expected = checked[side]["diff_spans"]
            if expected is not None:
                mapping = _document(layers[side] / f"{side}_a7c2_201_map.json")
                spans = mapping["custom_look_preservation"]["spans"]
                if [{"off_start": s["off_start"], "off_end": s["off_end"]} for s in spans] != expected:
                    raise ValueError(f"{side} scanner ranges disagree with baseline differences")
    bootin = root / "bootin.elf"
    if profile == "stock_201" and bootin.exists():
        if {"size": bootin.stat().st_size, "sha256": sha256_path(bootin)} != core["/usr/bin/bootin.elf"]:
            raise ValueError("Unexpected stock bootin.elf")
    return core


def file_plan(profile: str = DEFAULT_PROFILE, baseline_dir: Path | None = None,
              layers: dict[str, Path] | None = None, official_dir: Path | None = None) -> list[dict]:
    """Pre-Linux images first, then 68 strings and image, with MPR and AP last."""
    root = _baseline(profile, baseline_dir)
    bank, table = _language_inputs(root, profile)
    layers = layers or _layer_dirs(profile)
    manifests = _layer_manifests(layers, profile)
    core = _core_inputs(root, profile, layers, official_dir)

    def binary(layer: str, target: str) -> dict:
        name = Path(target).name
        source = core[target]
        if layer == "resources_image":
            record = manifests["resources"]["image_00_32_IPSX"]
            directory = layers["resources"]
            input_hash, size, output_hash = record["input_sha256"], record["input_bytes"], record["output_sha256"]
        else:
            record = manifests[layer]
            directory = layers[layer]
            input_hash, size = record["input_binary"]["sha256"], record["input_binary"]["size"]
            output_hash = record["output_binary"]["sha256"]
        if (size, input_hash) != (source["size"], source["sha256"]):
            raise ValueError(f"Layer built from a different baseline: {target}")
        return {"layer": layer, "target": target, "live": root / name, "patched": directory / name,
                "live_size": size, "live_sha256": input_hash, "patched_sha256": output_hash}

    plan = [binary("cp", "/cp/cpapp-b.bin"), binary("avcam", "/system/av-cam.bin")]
    strings = manifests["resources"]["string_uxc"]["files"]
    if table.keys() != strings.keys():
        raise ValueError("Mismatched baseline and resource language tables")
    for name in sorted(table):
        record = strings[name]
        if (record["input_bytes"], record["input_sha256"]) != (table[name]["bytes"], table[name]["sha256"]):
            raise ValueError(f"Language bank built from a different baseline: {name}")
        plan.append({
            "layer": "resources_string", "target": f"/usr/share/app/{name}",
            "live": bank / name, "patched": layers["resources"] / "uxc" / name,
            "patched_sha256": record["output_sha256"],
            "live_size": table[name]["bytes"], "live_sha256": table[name]["sha256"],
        })
    return [*plan, binary("resources_image", "/usr/share/app/image_00_32_IPSX.uxc"),
            binary("mpr", "/usr/lib/libmpr.so"), binary("ap", "/usr/lib/appFw.so")]


def _verify_spans(side: str, directory: Path, patch: dict, source: Path, staged: Path, profile: str) -> dict:
    # Stage 1 records counts in the patch manifest and ranges in its sibling scanner map.
    name = f"{side}_a7c2_201_map.json"
    path = directory / name
    if directory == ASPECT6 / side / "out" and profile == DEFAULT_PROFILE:
        path = ASPECT6 / side / "re" / name
    mapping = _document(path)
    assert mapping["binary"]["sha256"] == patch["input_binary"]["sha256"] == sha256_path(source)
    recorded = mapping["custom_look_preservation"]
    proof = patch["custom_look_preservation"]
    spans = recorded["spans"]
    overlap_key = "zero_overlap_with_ap_patches" if side == "ap" else "zero_overlap_with_aspect6_writes"
    assert recorded[overlap_key] is True and proof["all_spans_byte_identical"] is True
    assert proof["spans_checked"] == recorded["coalesced_span_count"] == len(spans)
    assert proof.get("spans", spans) == spans
    expected = get_profile_config(SPEC, profile)[f"expected_{side}_diff_spans"]
    if expected is not None:
        assert len(spans) == expected
    if profile == "stock_201":
        assert recorded["total_diff_bytes"] == 0
    previous_end = 0
    with source.open("rb") as before, staged.open("rb") as after:
        for span in spans:
            start, end = int(span["off_start"], 16), int(span["off_end"], 16)
            assert previous_end <= start < end <= patch["input_binary"]["size"]
            before.seek(start)
            after.seek(start)
            data = before.read(end - start)
            assert len(data) == end - start and data == after.read(end - start), f"{side} span changed at {start:#x}"
            previous_end = end
    return {"spans": len(spans), "identical": len(spans)}


def verify_custom_looks(staged: dict[str, Path], profile: str = DEFAULT_PROFILE,
                        baseline_dir: Path | None = None, layers: dict[str, Path] | None = None) -> dict:
    root = _baseline(profile, baseline_dir)
    layers = layers or _layer_dirs(profile)
    manifests = _layer_manifests(layers, profile)
    out = {}
    for side, target in (("ap", "/usr/lib/appFw.so"), ("cp", "/cp/cpapp-b.bin")):
        out[side] = _verify_spans(side, layers[side], manifests[side], root / Path(target).name, staged[target], profile)
    if profile != DEFAULT_PROFILE:
        return {**out, "all_spans_byte_identical": True}

    res_man = manifests["resources"]
    img = staged["/usr/share/app/image_00_32_IPSX.uxc"].read_bytes()
    recs = res_man["preserved_custom_looks"]["image_records"]
    assert len(recs) == 3
    for key, r in recs.items():
        blob = img[r["payload_offset"]:r["payload_offset"] + r["bytes"]]
        assert hashlib.sha256(blob).hexdigest() == r["payload_sha256"], f"image record {key} changed"
    out["image_records"] = {"records": len(recs), "identical": len(recs)}
    out["resources_manifest_all_6_custom_looks_preserved"] = res_man["verification"]["all_6_custom_looks_preserved"]
    assert out["resources_manifest_all_6_custom_looks_preserved"] is True
    return out


def verify_cross_layer(layers: dict[str, Path] | None = None) -> dict:
    layers = layers or _layer_dirs(DEFAULT_PROFILE)
    mpr_man = _document(layers["mpr"] / "mpr_patch_manifest.json")
    ap_man = _document(layers["ap"] / "ap_patch_manifest.json")
    res_man = _document(layers["resources"] / "resources_manifest.json")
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


def check_build_output(output: Path, *inputs: Path, allow_default: bool = False) -> None:
    check_output(output, directory=True)
    protected = [*inputs, LIVE_DIR, Path(SPEC["paths"]["official_extracted_dir"]),
                 WORKSPACE / "backups", WORKSPACE / "extracted", WORKSPACE / "refs",
                 WORKSPACE / "guard/build", *_layer_dirs(DEFAULT_PROFILE).values()]
    if not allow_default:
        protected.append(OUT_DIR)
    dest = output.resolve()
    if any(dest.is_relative_to(path.resolve()) or path.resolve().is_relative_to(dest / "fs")
           for path in protected):
        raise ValueError("Build output overlaps protected inputs or default outputs")


def build(profile: str = DEFAULT_PROFILE, baseline_dir: Path | None = None, out_dir: Path | None = None,
          ap_dir: Path | None = None, cp_dir: Path | None = None, avcam_dir: Path | None = None,
          mpr_dir: Path | None = None, resources_dir: Path | None = None, *,
          official_dir: Path | None = None) -> dict:
    assert ASPECT6_LIVE_DEVICE_ENABLED is False and SPEC["live_device_enabled"] is False
    root = _baseline(profile, baseline_dir)
    layers = _layer_dirs(profile, ap=ap_dir, cp=cp_dir, avcam=avcam_dir, mpr=mpr_dir, resources=resources_dir)
    legacy = profile == DEFAULT_PROFILE and all(path is None for path in (
        baseline_dir, out_dir, ap_dir, cp_dir, avcam_dir, mpr_dir, resources_dir))
    output = out_dir or (OUT_DIR if profile == DEFAULT_PROFILE else ASPECT6 / f"out_{profile}")
    check_build_output(output, root, official_dir or Path(SPEC["paths"]["official_extracted_dir"]),
                       *layers.values(), allow_default=profile == DEFAULT_PROFILE)
    if any(os.path.lexists(output / name) for name in RETIRED_OUTPUTS):
        raise ValueError("Historical ARD/AFD in candidate output; isolate the mixed generation first")
    plan = file_plan() if legacy else file_plan(profile, root, layers, official_dir)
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

    check_output(output, directory=True)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".building-", dir=output) as td:
        stage = Path(td)
        result = _build_generation(plan, stage, profile, root, layers, legacy)
        if fcntl is not None and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"):
            fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                _publish_generation(stage, None if legacy else output)
            finally:
                os.close(fd)
        else:
            lock_path = output / ".publish.lock"
            with lock_path.open("a+b") as lock_file:
                try:
                    import msvcrt
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
                    try:
                        _publish_generation(stage, None if legacy else output)
                    finally:
                        lock_file.seek(0)
                        msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                except ImportError:
                    _publish_generation(stage, None if legacy else output)
            lock_path.unlink(missing_ok=True)
        return result


def _publish_generation(stage: Path, out_dir: Path | None = None) -> None:
    destinations = (FS_DIR, FORWARD_PATH, ARD_PATH, MASTER_MANIFEST)
    if out_dir is not None:
        destinations = tuple(out_dir / path.name for path in (FS_DIR, FORWARD_PATH, ARD_PATH, AFD_PATH, MASTER_MANIFEST))
    for dst in destinations:
        check_output(dst, directory=(dst == destinations[0]))
    previous = Path(tempfile.mkdtemp(prefix=".previous-", dir=out_dir or OUT_DIR))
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


def _forward_afd(plan: list[dict], staged: dict[str, Path], stage: Path) -> dict:
    path = stage / AFD_PATH.name
    specs = [ac.AfdInputSpec(p["target"], p["live"], staged[p["target"]],
                             at.default_entry_flags(p["target"]), target_force_spans(p["target"])) for p in plan]
    summary = ac.pack_afd(specs, path)
    files = ac.parse_afd(path.read_bytes())["files"]
    forward = at.parse_ard((stage / FORWARD_PATH.name).read_bytes())["files"]
    for candidate, ard, expected in zip(files, forward, plan, strict=True):
        assert candidate["target_path"] == ard["target_path"] == expected["target"]
        assert candidate["entry_flags"] == ard["entry_flags"] and candidate["chunks"] == ard["chunks"]
        assert candidate["expected_before_sha256"].hex() == expected["live_sha256"]
        assert candidate["expected_after_sha256"].hex() == expected["patched_sha256"]
        assert candidate["expected_before_size"] == expected["live_size"]
        assert candidate["target_after_size"] == ard["orig_size"]
    return {"path": path.name, "size_bytes": summary["total_bytes"], "sha256": sha256_path(path),
            "files": len(files), "payload_crc32": summary["payload_crc32"]}


def _stage_targets(plan: list[dict], fs_dir: Path) -> tuple[dict[str, Path], list[dict], int, int]:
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
    return staged, files_out, total_forward, total_diff_bytes


def _pack_pair(plan: list[dict], staged: dict[str, Path], stage: Path) -> tuple[dict, dict, dict]:
    ard_path = stage / ARD_PATH.name
    forward_path = stage / FORWARD_PATH.name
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
    for entry, p in zip(transaction["targets"], plan, strict=True):
        assert entry["target"] == p["target"]
        assert entry["before_sha256"] == p["live_sha256"] and entry["after_sha256"] == p["patched_sha256"]
    return transaction, forward_summary, ard_summary


def _host_roundtrip(plan: list[dict], staged: dict[str, Path], stage: Path) -> tuple[int, int, list[str]]:
    """Verify both endpoints on a scratch copy independently of the guest."""
    with tempfile.TemporaryDirectory(prefix="aspect6_rb_", dir=stage) as td:
        root = Path(td)
        for p in plan:
            dst = root / p["target"].lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p["live"], dst)
        at.apply_ard_host(stage / FORWARD_PATH.name, root)
        applied = 0
        for p in plan:
            path = root / p["target"].lstrip("/")
            assert filecmp.cmp(path, staged[p["target"]], shallow=False)
            assert sha256_path(path) == p["patched_sha256"], f"host forward mismatch {p['target']}"
            applied += 1
        results = at.apply_ard_host(stage / ARD_PATH.name, root)
        restored = 0
        for p in plan:
            path = root / p["target"].lstrip("/")
            assert filecmp.cmp(path, p["live"], shallow=False)
            got = sha256_path(path)
            assert got == p["live_sha256"], f"host rollback mismatch {p['target']}"
            restored += 1
        statuses = sorted({r["status"] for r in results})
    assert applied == restored == 73
    return applied, restored, statuses


def _build_generation(plan: list[dict], stage: Path, profile: str, root: Path,
                      layers: dict[str, Path], legacy: bool) -> dict:
    staged, files_out, total_forward, total_diff_bytes = _stage_targets(plan, stage / FS_DIR.name)
    custom = verify_custom_looks(staged, profile, root, layers)
    cross = verify_cross_layer(layers)
    identity = _gate1_manifest(root, profile)["identity"]
    transaction, forward_summary, ard_summary = _pack_pair(plan, staged, stage)
    assert transaction["forward_payload"] == total_forward
    budget = tx.ledger(transaction)
    applied, restored, statuses = _host_roundtrip(plan, staged, stage)
    manifest = {
        "schema": "a7c2_aspect6_master_manifest_v2_offline",
        "live_device_enabled": ASPECT6_LIVE_DEVICE_ENABLED,
        "camera": {**SPEC["camera"], "region": identity["region"], "serial_sha256": identity["serial_sha256"]},
        "baseline": "backups/gate1_live_20261123_full_primary/original" if legacy else "owner_backup",
        "file_count": len(plan),
        "layers": {k: sum(1 for f in files_out if f["layer"] == k) for k in
                   ("ap", "cp", "avcam", "mpr", "resources_image", "resources_string")},
        "budget_bytes": BUDGET,
        "forward_write_bytes_total": total_forward,
        "exact_changed_bytes_total": total_diff_bytes,
        "transaction": {key: value for key, value in transaction.items() if key != "targets"},
        "logical_write_budget": budget,
        "forward_ard1": {
            "path": FORWARD_PATH.name, "size_bytes": forward_summary["total_bytes"],
            "sha256": transaction["forward_sha256"], "files": len(forward_summary["files"]),
            "payload_crc32": forward_summary["payload_crc32"],
        },
        "rollback_ard1": {
            "path": ARD_PATH.name,
            "size_bytes": transaction["rollback_bytes"],
            "sha256": transaction["rollback_sha256"],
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
    if not legacy:
        manifest.update(
            profile=profile, tx_generation=transaction["generation"], bytes_worst_case=budget["upper_bytes"],
            forward_afd1=_forward_afd(plan, staged, stage),
            host_roundtrip={"forward_sha256_match": applied, "rollback_sha256_match": restored, "status": "PASS"},
        )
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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--profile", choices=VALID_PROFILES, default=DEFAULT_PROFILE)
    for name in ("baseline", "out", "official", *LAYERS):
        parser.add_argument(f"--{name}-dir", type=Path)
    try:
        m = build(**vars(parser.parse_args(argv)))
    except (OSError, ValueError, AssertionError, KeyError) as exc:
        parser.error(str(exc) or "Offline bundle verification failed")
    print(
        f"[OK] files={m['file_count']} layers={m['layers']} forward_write={m['forward_write_bytes_total']} B "
        f"exact_changed={m['exact_changed_bytes_total']} B ard1={m['rollback_ard1']['size_bytes']} B "
        f"ard1_sha256={m['rollback_ard1']['sha256']} host_rollback={m['host_rollback']['restored_sha256_match']}/73 "
        f"custom_looks={m['custom_look_preservation']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
