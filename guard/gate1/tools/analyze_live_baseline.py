#!/usr/bin/env python3
"""Offline & live baseline analyzer for A7C II 2.01 (68 bank-5 UXCs + cpapp-b.bin caves)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import sys
from typing import Any

PHASE1_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = PHASE1_ROOT / "scripts"
NFLASHA15_PATH = PHASE1_ROOT / "extracted/fdat_tar/0700_part_image/dev/nflasha15"
OFFICIAL_CP_PATH = PHASE1_ROOT / "extracted/targets/cpapp-b.bin"

CPAPP_VA_BASE = 0x108000
CPAPP_CAVES: dict[str, dict[str, int]] = {
    "cave1": {
        "file_start": 0xD91,
        "file_end": 0x20000,
        "va_start": CPAPP_VA_BASE + 0xD91,
        "va_end": CPAPP_VA_BASE + 0x20000,
        "size": 0x20000 - 0xD91,
    },
    "cave2": {
        "file_start": 0x1100B7F,
        "file_end": 0x1140B80,
        "va_start": CPAPP_VA_BASE + 0x1100B7F,
        "va_end": CPAPP_VA_BASE + 0x1140B80,
        "size": 0x1140B80 - 0x1100B7F,
    },
}


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _has_posix_open_flags() -> bool:
    return hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_NONBLOCK")


def _open_windows_input(path: Path):
    """Reject links and reparse points, then check the open handle against the inspected file."""
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode)
            or getattr(before, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"Expected a regular input file: {path.name}")
    source = path.open("rb")
    try:
        opened = os.fstat(source.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError(f"Input changed while opening: {path.name}")
        return source
    except BaseException:
        source.close()
        raise


def _import_ext2_reader():
    scripts_str = str(SCRIPTS_DIR)
    if scripts_str not in sys.path:
        sys.path.insert(0, scripts_str)
    from extract_targets import Ext2Reader

    if _has_posix_open_flags():
        return Ext2Reader

    # ImageReader opens with O_NOFOLLOW | O_NONBLOCK. Keep its validation and
    # existing context manager, changing only how the source is opened on Windows.
    from extract_targets import MAX_IMAGE_BYTES
    from unpack_bodydata import file_identity, verify_input

    class WindowsExt2Reader(Ext2Reader):
        def __init__(self, image_path, expected=None):
            self.path = image_path
            self.f = _open_windows_input(image_path)
            try:
                self.identity = (verify_input(self.f, image_path, expected)
                                 if expected else file_identity(self.f))
                self.image_size = self.identity[2]
                if not 0 < self.image_size <= MAX_IMAGE_BYTES:
                    raise ValueError(f"Unsupported filesystem image size: {self.image_size}")
                self._read_geometry()
            except BaseException:
                self.close()
                raise

    return WindowsExt2Reader


def is_bank5_string_uxc_name(filename: str) -> bool:
    return filename.startswith("string_") and (
        filename.endswith("_horizontal.uxc") or filename.endswith("_vertical.uxc")
    )


def load_official_bank5_uxcs(nflasha15_path: Path = NFLASHA15_PATH) -> dict[str, bytes]:
    """Extract all 68 official bank-5 string_*.uxc files in-memory from nflasha15 (read-only)."""
    Ext2Reader = _import_ext2_reader()
    from extract_targets import OFFICIAL_PARTITIONS, is_bank5_uxc_path

    uxc_map: dict[str, bytes] = {}
    with Ext2Reader(nflasha15_path, OFFICIAL_PARTITIONS["nflasha15"]) as ext15:
        walk = ext15.walk()
        paths = sorted(
            p
            for p, info in walk.items()
            if info.get("type") == "file"
            and is_bank5_uxc_path(p)
        )
        for p in paths:
            name = PurePosixPath(p).name
            uxc_map[name] = ext15.read_file_bytes(ext15.read_inode(walk[p]["ino"]))
    if len(uxc_map) != 68:
        raise RuntimeError(f"Expected 68 official bank-5 UXC files, found {len(uxc_map)}")
    return uxc_map


def parse_uxc_string_table(data: bytes) -> dict[str, Any]:
    """Parse a UXC-v7 bank-5 string resource table (supports stock 2860 & expanded counts)."""
    if len(data) < 16 or data[:8] != b"uxc\x07\x00\x00\x00\x00":
        raise ValueError(f"Invalid UXC-v7 string header: {data[:8]!r}")
    kind, bank_word, descriptor = struct.unpack_from("<HHI", data, 8)
    count = descriptor & 0x1FFF
    if kind != 8 or bank_word != 5 or count <= 0:
        raise ValueError(
            f"Unexpected UXC bank-5 header fields: kind={kind}, bank={bank_word}, count={count}"
        )
    valid_descs = (count | (count << 12), count | (((count + 1) & ~1) << 12))
    if descriptor not in valid_descs:
        raise ValueError(f"Unsupported UXC index descriptor: 0x{descriptor:08x}")

    id_base_disk = 0x1E000000 + (bank_word << 13)
    id_base_runtime = 0x02000000 + (bank_word << 13)
    data_base = (16 + 2 * count + 3) & ~3
    if data_base > len(data):
        raise ValueError("UXC file truncated before string pool")

    indices = struct.unpack_from(f"<{count}H", data, 16)
    free_ids: list[int] = []
    entries: dict[int, dict[str, Any]] = {}
    for idx, ptr in enumerate(indices):
        runtime_id = id_base_runtime + idx
        disk_id = id_base_disk + idx
        if ptr == 0xFFFF:
            free_ids.append(runtime_id)
            continue
        rec_off = data_base + 4 * ptr
        if rec_off + 5 > len(data):
            raise ValueError(
                f"UXC record out of bounds at slot 0x{runtime_id:08x} (off=0x{rec_off:x})"
            )
        stored_id = struct.unpack_from("<I", data, rec_off)[0]
        if stored_id != disk_id:
            raise ValueError(
                f"UXC record ID mismatch at slot 0x{runtime_id:08x}: stored=0x{stored_id:08x}, expected=0x{disk_id:08x}"
            )
        end = data.find(b"\x00", rec_off + 4)
        if end < 0:
            raise ValueError(f"Unterminated string at slot 0x{runtime_id:08x}")
        text = data[rec_off + 4 : end].decode("utf-8", errors="replace")
        entries[runtime_id] = {
            "index": idx,
            "pointer": ptr,
            "disk_id": disk_id,
            "text": text,
        }

    return {
        "kind": kind,
        "bank_word": bank_word,
        "count": count,
        "id_base_disk": id_base_disk,
        "id_base_runtime": id_base_runtime,
        "data_base": data_base,
        "bytes": len(data),
        "free_ids": free_ids,
        "free_count": len(free_ids),
        "occupied_count": len(entries),
        "entries": entries,
    }


def _contiguous_runs(sorted_ids: list[int], min_run: int) -> list[dict[str, Any]]:
    if not sorted_ids:
        return []
    runs: list[dict[str, Any]] = []
    start = prev = sorted_ids[0]
    for val in sorted_ids[1:]:
        if val == prev + 1:
            prev = val
        else:
            length = prev - start + 1
            if length >= min_run:
                runs.append(
                    {
                        "start": start,
                        "start_hex": hex(start),
                        "end": prev,
                        "end_hex": hex(prev),
                        "len": length,
                    }
                )
            start = prev = val
    length = prev - start + 1
    if length >= min_run:
        runs.append(
            {
                "start": start,
                "start_hex": hex(start),
                "end": prev,
                "end_hex": hex(prev),
                "len": length,
            }
        )
    return runs


def compute_bank5_free_slots(
    uxc_map: dict[str, bytes],
    min_run: int = 6,
    official_map: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    """Compute cross-file free-slot intersection, contiguous runs, and optional diffs vs official."""
    if not uxc_map:
        raise ValueError("uxc_map must not be empty")

    parsed_live: dict[str, dict[str, Any]] = {}
    for name in sorted(uxc_map):
        parsed_live[name] = parse_uxc_string_table(uxc_map[name])

    common_free = sorted(
        set.intersection(*(set(p["free_ids"]) for p in parsed_live.values()))
    )
    runs = _contiguous_runs(common_free, min_run=min_run)
    counts = [p["count"] for p in parsed_live.values()]
    id_base_runtime = next(iter(parsed_live.values()))["id_base_runtime"]

    result: dict[str, Any] = {
        "file_count": len(parsed_live),
        "min_count": min(counts),
        "max_count": max(counts),
        "id_base_runtime": hex(id_base_runtime),
        "max_runtime_id": hex(id_base_runtime + max(counts) - 1),
        "common_free_count": len(common_free),
        "common_free_ids_hex": [hex(x) for x in common_free],
        "min_run": min_run,
        "contiguous_runs": runs,
    }

    if official_map is not None:
        parsed_official = {
            name: parse_uxc_string_table(official_map[name])
            for name in sorted(official_map)
        }
        modified_files: list[dict[str, Any]] = []
        missing_files = sorted(set(official_map) - set(uxc_map))
        extra_files = sorted(set(uxc_map) - set(official_map))

        slot_diffs: dict[int, dict[str, Any]] = {}
        native_limit = (
            next(iter(parsed_official.values()))["count"]
            if parsed_official
            else 2860
        )

        for name in sorted(set(official_map) & set(uxc_map)):
            off_raw = official_map[name]
            live_raw = uxc_map[name]
            if off_raw == live_raw:
                continue
            off_p = parsed_official[name]
            live_p = parsed_live[name]
            modified_files.append(
                {
                    "file": name,
                    "official_bytes": len(off_raw),
                    "live_bytes": len(live_raw),
                    "official_sha256": _sha256_hex(off_raw),
                    "live_sha256": _sha256_hex(live_raw),
                    "official_count": off_p["count"],
                    "live_count": live_p["count"],
                }
            )
            all_rids = sorted(set(off_p["entries"]) | set(live_p["entries"]))
            for rid in all_rids:
                off_e = off_p["entries"].get(rid)
                live_e = live_p["entries"].get(rid)
                if off_e is None and live_e is not None:
                    kind = (
                        "appended"
                        if (rid - id_base_runtime) >= native_limit
                        else "newly_occupied"
                    )
                elif off_e is not None and live_e is None:
                    kind = "cleared"
                elif off_e is not None and live_e is not None and off_e["text"] != live_e["text"]:
                    kind = "modified_text"
                else:
                    continue

                entry = slot_diffs.setdefault(
                    rid,
                    {
                        "runtime_id": hex(rid),
                        "slot_index": rid - id_base_runtime,
                        "kind": kind,
                        "files_changed": [],
                        "sample_texts": {},
                    },
                )
                entry["files_changed"].append(name)
                if len(entry["sample_texts"]) < 4 or name in (
                    "string_english_horizontal.uxc",
                    "string_simplifiedchinese_horizontal.uxc",
                ):
                    entry["sample_texts"][name] = {
                        "official": off_e["text"] if off_e else None,
                        "live": live_e["text"] if live_e else None,
                    }

        result["diff_vs_official"] = {
            "all_match_official": (
                not modified_files and not missing_files and not extra_files
            ),
            "missing_files": missing_files,
            "extra_files": extra_files,
            "modified_file_count": len(modified_files),
            "modified_files": modified_files,
            "modified_slot_count": len(slot_diffs),
            "modified_slots": [slot_diffs[rid] for rid in sorted(slot_diffs)],
            "newly_occupied_native_ids": [
                hex(rid)
                for rid, d in sorted(slot_diffs.items())
                if d["kind"] == "newly_occupied"
            ],
            "appended_ids": [
                hex(rid)
                for rid, d in sorted(slot_diffs.items())
                if d["kind"] == "appended"
            ],
            "modified_existing_ids": [
                hex(rid)
                for rid, d in sorted(slot_diffs.items())
                if d["kind"] == "modified_text"
            ],
            "cleared_ids": [
                hex(rid)
                for rid, d in sorted(slot_diffs.items())
                if d["kind"] == "cleared"
            ],
        }

    return result


def _interval_overlaps(start: int, end: int, cave_start: int, cave_end: int) -> bool:
    return max(start, cave_start) < min(end, cave_end)


def _format_diff_range(
    start: int, end: int, va_base: int, kind: str = "modified"
) -> dict[str, Any]:
    c1 = CPAPP_CAVES["cave1"]
    c2 = CPAPP_CAVES["cave2"]
    ov1 = _interval_overlaps(start, end, c1["file_start"], c1["file_end"])
    ov2 = _interval_overlaps(start, end, c2["file_start"], c2["file_end"])
    overlapping = [name for name, hit in (("cave1", ov1), ("cave2", ov2)) if hit]
    return {
        "file_offset": start,
        "file_offset_hex": hex(start),
        "file_end": end,
        "file_end_hex": hex(end),
        "va_offset": va_base + start,
        "va_offset_hex": hex(va_base + start),
        "va_end": va_base + end,
        "va_end_hex": hex(va_base + end),
        "length": end - start,
        "kind": kind,
        "overlaps_cave1": ov1,
        "overlaps_cave2": ov2,
        "overlapping_caves": overlapping,
    }


def diff_byte_ranges(
    official: bytes, live: bytes, va_base: int = CPAPP_VA_BASE
) -> list[dict[str, Any]]:
    """Return contiguous modified byte ranges between official and live binaries."""
    common = min(len(official), len(live))
    block_size = 65536
    raw_ranges: list[tuple[int, int, str]] = []
    run_start: int | None = None

    off = 0
    while off < common:
        end_blk = min(common, off + block_size)
        if official[off:end_blk] == live[off:end_blk]:
            if run_start is not None:
                raw_ranges.append((run_start, off, "modified"))
                run_start = None
            off = end_blk
            continue
        for pos in range(off, end_blk):
            if official[pos] != live[pos]:
                if run_start is None:
                    run_start = pos
            else:
                if run_start is not None:
                    raw_ranges.append((run_start, pos, "modified"))
                    run_start = None
        off = end_blk

    if run_start is not None:
        raw_ranges.append((run_start, common, "modified"))

    if len(live) > len(official):
        raw_ranges.append((len(official), len(live), "appended"))
    elif len(live) < len(official):
        raw_ranges.append((len(live), len(official), "truncated"))

    return [
        _format_diff_range(start, end, va_base=va_base, kind=kind)
        for start, end, kind in raw_ranges
    ]


def summarize_cpapp_caves(
    diff_ranges: list[dict[str, Any]], va_base: int = CPAPP_VA_BASE
) -> dict[str, Any]:
    """Compute cave overlap and remaining untouched subranges for Cave 1 and Cave 2."""
    caves_out: dict[str, Any] = {}
    for cave_name, info in CPAPP_CAVES.items():
        c_start = info["file_start"]
        c_end = info["file_end"]
        overlaps: list[tuple[int, int]] = []
        for r in diff_ranges:
            ov_s = max(r["file_offset"], c_start)
            ov_e = min(r["file_end"], c_end)
            if ov_s < ov_e:
                overlaps.append((ov_s, ov_e))
        overlaps.sort()

        merged_ov: list[tuple[int, int]] = []
        for s, e in overlaps:
            if merged_ov and s <= merged_ov[-1][1]:
                merged_ov[-1] = (merged_ov[-1][0], max(merged_ov[-1][1], e))
            else:
                merged_ov.append((s, e))

        clean_subranges: list[dict[str, Any]] = []
        cursor = c_start
        for s, e in merged_ov:
            if cursor < s:
                clean_subranges.append(
                    {
                        "file_start": cursor,
                        "file_start_hex": hex(cursor),
                        "file_end": s,
                        "file_end_hex": hex(s),
                        "va_start_hex": hex(va_base + cursor),
                        "va_end_hex": hex(va_base + s),
                        "bytes": s - cursor,
                    }
                )
            cursor = max(cursor, e)
        if cursor < c_end:
            clean_subranges.append(
                {
                    "file_start": cursor,
                    "file_start_hex": hex(cursor),
                    "file_end": c_end,
                    "file_end_hex": hex(c_end),
                    "va_start_hex": hex(va_base + cursor),
                    "va_end_hex": hex(va_base + c_end),
                    "bytes": c_end - cursor,
                }
            )

        mod_bytes = sum(e - s for s, e in merged_ov)
        largest = max(clean_subranges, key=lambda x: x["bytes"], default=None)
        caves_out[cave_name] = {
            "file_start_hex": hex(c_start),
            "file_end_hex": hex(c_end),
            "va_start_hex": hex(info["va_start"]),
            "va_end_hex": hex(info["va_end"]),
            "total_bytes": info["size"],
            "modified_bytes": mod_bytes,
            "untouched": mod_bytes == 0,
            "overlapping_ranges": [
                {
                    "file_offset_hex": hex(s),
                    "file_end_hex": hex(e),
                    "va_offset_hex": hex(va_base + s),
                    "length": e - s,
                }
                for s, e in merged_ov
            ],
            "clean_subranges": clean_subranges,
            "largest_clean_bytes": largest["bytes"] if largest else 0,
            "largest_clean_range": largest,
        }
    return caves_out


def read_official_cp(path: Path) -> bytes:
    _import_ext2_reader()
    from extract_targets import OFFICIAL_TARGETS
    from unpack_bodydata import assert_input_unchanged, open_regular, verify_input

    opener = open_regular if _has_posix_open_flags() else _open_windows_input
    with opener(path) as source:
        identity = verify_input(source, path, OFFICIAL_TARGETS["cpapp-b.bin"])
        data = source.read(identity[2])
        assert_input_unchanged(source, path, identity)
    return data


def analyze_live_baseline(
    live_cp_path: Path,
    live_uxc_dir: Path,
    official_cp_path: Path = OFFICIAL_CP_PATH,
    nflasha15_path: Path = NFLASHA15_PATH,
    min_run: int = 6,
) -> dict[str, Any]:
    """Analyze live cpapp-b.bin and 68 live bank-5 UXC files against official 2.01."""
    official_cp = read_official_cp(official_cp_path)
    live_cp = Path(live_cp_path).read_bytes()
    diff_ranges = diff_byte_ranges(official_cp, live_cp, va_base=CPAPP_VA_BASE)
    cave_summary = summarize_cpapp_caves(diff_ranges, va_base=CPAPP_VA_BASE)

    official_uxcs = load_official_bank5_uxcs(nflasha15_path)
    live_uxc_dir = Path(live_uxc_dir)
    live_uxcs: dict[str, bytes] = {}
    for p in sorted(live_uxc_dir.iterdir()):
        if p.is_file() and is_bank5_string_uxc_name(p.name):
            live_uxcs[p.name] = p.read_bytes()

    if not live_uxcs:
        raise ValueError(f"No bank-5 string_*.uxc files found under {live_uxc_dir}")

    uxc_report = compute_bank5_free_slots(
        live_uxcs, min_run=min_run, official_map=official_uxcs
    )

    off_sha = _sha256_hex(official_cp)
    live_sha = _sha256_hex(live_cp)
    total_cp_diff_bytes = sum(r["length"] for r in diff_ranges)

    return {
        "cpapp": {
            "official_bytes": len(official_cp),
            "live_bytes": len(live_cp),
            "official_sha256": off_sha,
            "live_sha256": live_sha,
            "matches_official": off_sha == live_sha,
            "diff_range_count": len(diff_ranges),
            "total_diff_bytes": total_cp_diff_bytes,
            "diff_ranges": diff_ranges,
            "caves": cave_summary,
        },
        "uxc_bank5": uxc_report,
        "summary": {
            "cpapp_matches_official": off_sha == live_sha,
            "cpapp_diff_range_count": len(diff_ranges),
            "cpapp_total_diff_bytes": total_cp_diff_bytes,
            "cave1_untouched": cave_summary["cave1"]["untouched"],
            "cave1_largest_clean_bytes": cave_summary["cave1"]["largest_clean_bytes"],
            "cave2_untouched": cave_summary["cave2"]["untouched"],
            "cave2_largest_clean_bytes": cave_summary["cave2"]["largest_clean_bytes"],
            "uxc_file_count": uxc_report["file_count"],
            "uxc_common_free_count": uxc_report["common_free_count"],
            "uxc_contiguous_runs_ge_min": len(uxc_report["contiguous_runs"]),
            "uxc_modified_file_count": uxc_report["diff_vs_official"][
                "modified_file_count"
            ],
            "uxc_modified_slot_count": uxc_report["diff_vs_official"][
                "modified_slot_count"
            ],
        },
    }


def analyze_official_only(
    official_cp_path: Path = OFFICIAL_CP_PATH,
    nflasha15_path: Path = NFLASHA15_PATH,
    min_run: int = 6,
) -> dict[str, Any]:
    """Run purely offline baseline inspection on official 2.01 nflasha15 + cpapp-b.bin."""
    official_cp = read_official_cp(official_cp_path)
    official_uxcs = load_official_bank5_uxcs(nflasha15_path)
    uxc_report = compute_bank5_free_slots(
        official_uxcs, min_run=min_run, official_map=official_uxcs
    )
    cave_summary = summarize_cpapp_caves([], va_base=CPAPP_VA_BASE)
    for cname, cinfo in CPAPP_CAVES.items():
        chunk = official_cp[cinfo["file_start"] : cinfo["file_end"]]
        cave_summary[cname]["official_all_zero"] = all(b == 0 for b in chunk)

    return {
        "mode": "official-only",
        "cpapp": {
            "official_bytes": len(official_cp),
            "official_sha256": _sha256_hex(official_cp),
            "caves": cave_summary,
        },
        "uxc_bank5": uxc_report,
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Analyze 68 bank-5 string_*.uxc files & cpapp-b.bin vs official 2.01"
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--official-only",
        action="store_true",
        help="Offline check on official 2.01 nflasha15 & extracted/targets/cpapp-b.bin",
    )
    mode.add_argument(
        "--live-dir",
        type=Path,
        help="Path to Gate 1 backup original/ directory (containing cpapp-b.bin and uxc/)",
    )
    ap.add_argument("--official-cp", type=Path, default=OFFICIAL_CP_PATH, help="Verified official cpapp-b.bin")
    ap.add_argument("--nflasha15", type=Path, default=NFLASHA15_PATH, help="Verified official nflasha15")
    ap.add_argument("--min-run", type=int, default=6, help="Minimum contiguous UXC run length")
    ap.add_argument("--json-out", type=Path, default=None, help="Optional JSON report path")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    if args.official_only:
        report = analyze_official_only(args.official_cp, args.nflasha15, args.min_run)
        uxc = report["uxc_bank5"]
        caves = report["cpapp"]["caves"]
        print(
            f"[OFFICIAL 2.01] cpapp-b.bin: {report['cpapp']['official_bytes']:,} B "
            f"sha256={report['cpapp']['official_sha256']}"
        )
        for cname in ("cave1", "cave2"):
            c = caves[cname]
            print(
                f"  - {cname}: file {c['file_start_hex']}..{c['file_end_hex']} "
                f"(VA {c['va_start_hex']}..{c['va_end_hex']}), "
                f"{c['total_bytes']:,} B, all_zero={c.get('official_all_zero')}"
            )
        print(
            f"[OFFICIAL 2.01] 68 bank-5 UXC intersection: count={uxc['file_count']}, "
            f"range={uxc['id_base_runtime']}..{uxc['max_runtime_id']}, "
            f"common_free={uxc['common_free_count']} slots, "
            f"contiguous_runs>={args.min_run}: {len(uxc['contiguous_runs'])}"
        )
        for run in uxc["contiguous_runs"]:
            print(f"  - run {run['start_hex']}..{run['end_hex']} (len={run['len']})")
    else:
        live_dir = args.live_dir
        report = analyze_live_baseline(
            live_cp_path=live_dir / "cpapp-b.bin",
            live_uxc_dir=live_dir / "uxc",
            official_cp_path=args.official_cp,
            nflasha15_path=args.nflasha15,
            min_run=args.min_run,
        )
        s = report["summary"]
        print(
            f"[LIVE DIFF] cpapp matches official={s['cpapp_matches_official']} "
            f"(diff_ranges={s['cpapp_diff_range_count']}, diff_bytes={s['cpapp_total_diff_bytes']})"
        )
        print(
            f"  - cave1 untouched={s['cave1_untouched']} largest_clean={s['cave1_largest_clean_bytes']:,} B; "
            f"cave2 untouched={s['cave2_untouched']} largest_clean={s['cave2_largest_clean_bytes']:,} B"
        )
        print(
            f"[LIVE DIFF] UXC files={s['uxc_file_count']}, common_free={s['uxc_common_free_count']}, "
            f"runs>={args.min_run}={s['uxc_contiguous_runs_ge_min']}, "
            f"modified_files={s['uxc_modified_file_count']}, modified_slots={s['uxc_modified_slot_count']}"
        )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        with args.json_out.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2, ensure_ascii=False)
            output.write("\n")
        print(f"[OK] Wrote {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
