#!/usr/bin/env python3
"""Build and verify a private ILCE-7CM2 2.01 Aspect6 transaction entirely offline."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

ASPECT6_LIVE_DEVICE_ENABLED = False
WORKSPACE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WORKSPACE))

from aspect6.config.offline_paths import (  # noqa: E402
    VALID_PROFILES, check_output, language_table_sha256, load_spec, write_output,
)
from aspect6.integration import build_aspect6_all as bundle  # noqa: E402
from aspect6.resources import build_resources  # noqa: E402
from aspect6.tools import preflight_baseline  # noqa: E402

PROFILES = {"stock_201": "stock_201", "dev_custom_looks_201": "dev_custom_looks_201",
            "compatible_custom_201": "custom_201"}


def _json(path: Path, data: dict) -> None:
    write_output(path, json.dumps(data, indent=2) + "\n")


def _build_layers(root: Path, dest: Path, profile: str, official: Path) -> dict:
    from aspect6.avcam import build_avcam
    from aspect6.mpr import build_mpr

    paths = {name: dest / name for name in bundle.LAYERS}
    check_output(dest, directory=True)
    for path in paths.values():
        check_output(path, directory=True)
    # The scanners bind their reference paths at import time. Run their native
    # CLIs with this build's reference only, without changing the host environment.
    env = {**os.environ, "ASPECT6_OFFICIAL_TARGETS": str(official), "PYTHONDONTWRITEBYTECODE": "1"}
    build_resources.build_all(profile=profile, baseline_dir=root, out_dir=paths["resources"])
    for side in ("ap", "cp"):
        script = WORKSPACE / f"aspect6/{side}/patch/build_{side}.py"
        subprocess.run([sys.executable, "-B", str(script), "--profile", profile,
                        "--baseline-dir", str(root), "--out-dir", str(paths[side])],
                       env=env, check=True)

    build_avcam.build(baseline_dir=root, out_dir=paths["avcam"])
    build_mpr.build(baseline_dir=root, out_dir=paths["mpr"])
    return {f"{name}_dir": path for name, path in paths.items()}


def _check_endpoints(report: dict, manifest: dict) -> None:
    strings = {}
    for row in manifest["files"]:
        target = row["target"]
        if row["layer"] == "resources_string":
            strings[Path(target).name] = {"bytes": row["live_size"], "sha256": row["live_sha256"]}
        else:
            assert report["core_hashes"][target] == {"size": row["live_size"], "sha256": row["live_sha256"]}
    assert len(strings) == 68 and language_table_sha256(strings) == report["string_baseline_table_sha256"]
    for side in ("ap", "cp"):
        count = report[side]["diff_span_count"]
        if count is not None:
            assert manifest["custom_look_preservation"][side] == {"spans": count, "identical": count}
    assert manifest["host_roundtrip"] == {
        "forward_sha256_match": 73, "rollback_sha256_match": 73, "status": "PASS",
    }
    assert manifest["file_count"] == manifest["host_byte_roundtrip_files"] == 73
    assert manifest["tx_generation"] == manifest["transaction"]["generation"]
    assert manifest["bytes_worst_case"] == manifest["logical_write_budget"]["upper_bytes"] < 1024**2


def _build_shim(out: Path, manifest: dict) -> dict:
    from guard.tools import build_aspect_tx_shim

    forward = out / "bundle" / bundle.FORWARD_PATH.name
    rollback = out / "bundle" / bundle.ARD_PATH.name
    guard = out / "guard"
    elf = guard / "aspect_tx_shim.elf"
    meta = guard / "aspect_tx_build_manifest.json"
    check_output(guard, directory=True)
    check_output(elf)
    check_output(meta)
    guard.mkdir(exist_ok=True)
    # Keep the generated header private and serialize only output-relative names.
    with tempfile.TemporaryDirectory(dir=guard, prefix=".shim-") as scratch:
        built = Path(scratch) / elf.name
        audit = build_aspect_tx_shim.build(forward_ard=forward, rollback_ard=rollback,
                                           out_elf=built, manifest_json=None)
        assert audit["tx_generation"] == manifest["tx_generation"]
        assert audit["forward_sha256"] == manifest["forward_ard1"]["sha256"]
        assert audit["rollback_sha256"] == manifest["rollback_ard1"]["sha256"]
        assert audit["elf_bytes"] == built.stat().st_size <= 32768
        assert audit["elf_sha256"] == bundle.sha256_path(built)
        assert audit["simd_insn_count"] == audit["armv81_plus_insn_count"] == 0
        audit.update(elf_path=elf.relative_to(out).as_posix(),
                     forward_ard_path=forward.relative_to(out).as_posix(),
                     rollback_ard_path=rollback.relative_to(out).as_posix())
        built.replace(elf)
        _json(meta, audit)
    return audit


def _report(summary: dict) -> str:
    proof = summary["host_roundtrip"]
    audit = summary["shim"]
    lines = ["# ILCE-7CM2 2.01 offline build", "",
             f"Profile `{summary['resolved_profile']}`", "",
             f"Preflight found {len(summary['conflicts'])} conflicts. Live device access is disabled.", "",
             f"Host SHA-256 roundtrip {proof['status']}. "
             f"Forward {proof['forward_sha256_match']}/73 and rollback {proof['rollback_sha256_match']}/73.", "",
             f"Worst-case logical writes `{summary['bytes_worst_case']}` bytes (< 1 MiB). "
             "Filesystem metadata and physical write amplification are unmeasured.", "",
             f"Transaction generation `{summary['tx_generation']}`", ""]
    if audit:
        lines.extend([f"Shim ELF SHA-256 `{audit['elf_sha256']}`", "",
                      f"AArch64 ELF, {audit['elf_bytes']} bytes, 0 SIMD and 0 ARMv8.1+ instructions."])
    else:
        lines.append("Shim build skipped.")
    return "\n".join(lines) + "\n"


def run_universal_build(baseline_dir: Path, out_dir: Path, *, profile: str = "auto",
                        official_dir: Path | None = None, build_shim: bool = True) -> dict:
    """Return a verified summary, or a blocked result containing only preflight evidence."""
    if ASPECT6_LIVE_DEVICE_ENABLED is not False:
        raise RuntimeError("Only offline builds are supported")
    root = baseline_dir.resolve()
    official = (official_dir or Path(load_spec()["paths"]["official_extracted_dir"])).resolve()
    bundle.check_build_output(out_dir, root, official)
    out = out_dir.resolve()
    if any(path.is_relative_to(out / name) for path in (root, official) for name in ("layers", "bundle", "guard")):
        raise ValueError("Output would overwrite a build input")
    report = preflight_baseline.run_preflight(root, official_dir=official_dir)
    out.mkdir(parents=True, exist_ok=True)
    _json(out / "preflight_report.json", report)
    write_output(out / "preflight_report.md", preflight_baseline._markdown(report))
    result = {"live_device_enabled": False, "preflight": report, "conflicts": report["conflicts"]}
    classification = report["classification"]
    if classification == "conflict_blocked" or report["conflicts"]:
        return {**result, "status": "conflict_blocked", "exit_code": 2, "resolved_profile": None}
    resolved = PROFILES[classification]
    if profile not in ("auto", resolved):
        raise ValueError(f"Requested profile {profile!r} contradicts preflight {classification!r}. Expected {resolved!r}")
    if any(report[side]["diff_spans"] is None for side in ("ap", "cp")):
        # A hash-pinned stock backup is itself a valid official comparison source.
        if resolved != "stock_201":
            raise ValueError("Modified backups require official appFw.so and cpapp-b.bin via --official-dir")
        official = root
    layers = _build_layers(root, out / "layers", resolved, official)
    manifest = bundle.build(profile=resolved, baseline_dir=root, out_dir=out / "bundle",
                            official_dir=official, **layers)
    _check_endpoints(report, manifest)
    audit = _build_shim(out, manifest) if build_shim else None
    summary = {
        **result, "status": "PASS", "exit_code": 0, "resolved_profile": resolved,
        "host_roundtrip": manifest["host_roundtrip"], "logical_write_budget": manifest["logical_write_budget"],
        "bytes_worst_case": manifest["bytes_worst_case"], "tx_generation": manifest["tx_generation"],
        "shim": audit, "shim_elf_sha256": audit["elf_sha256"] if audit else None,
    }
    _json(out / "universal_build_summary.json", summary)
    write_output(out / "UNIVERSAL_BUILD_REPORT.md", _report(summary))
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--baseline-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--profile", choices=("auto", *VALID_PROFILES), default="auto")
    parser.add_argument("--official-dir", type=Path)
    parser.add_argument("--skip-shim", dest="build_shim", action="store_false")
    args = parser.parse_args(argv)
    try:
        summary = run_universal_build(**vars(args))
    except (OSError, ValueError, KeyError, AssertionError, RuntimeError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc) or "Offline build verification failed")
    if summary["exit_code"]:
        print("conflict_blocked. See preflight_report.json", file=sys.stderr)
    else:
        print(f"[OK] {summary['resolved_profile']} generation={summary['tx_generation']} "
              f"roundtrip=73/73 bytes_worst_case={summary['bytes_worst_case']}")
    return summary["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
