"""Read-only ILCE-7CM2 2.01 baseline checks. All reported file ranges are half-open."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import stat
import struct
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from aspect6.config.offline_paths import (
    SPEC_PATH, STRING_UXC_NAMES, WORKSPACE, check_output, find_string_uxc_dir,
    get_profile_config, language_table_sha256, load_spec, validate_language_table, write_output,
)
from aspect6.resources.build_resources import parse_string_uxc, parse_uxd_records

AP = "appFw.so"
CP = "cpapp-b.bin"
IMAGE = "image_00_32_IPSX.uxc"
CORE = ("/usr/lib/appFw.so", "/cp/cpapp-b.bin", "/system/av-cam.bin",
        "/usr/lib/libmpr.so", "/usr/share/app/image_00_32_IPSX.uxc", "/usr/bin/bootin.elf")
MAPS = {side: WORKSPACE / f"aspect6/{side}/re/{side}_a7c2_201_map.json" for side in ("ap", "cp")}

# Stock ELF64 program headers in file order (type, flags, off, VA, PA, filesz, memsz, align).
AP_PHDRS = (
    (1, 5, 0, 0, 0, 0x51A6CFF, 0x51A6CFF, 0x10000),
    (1, 6, 0x51A7718, 0x51B7718, 0x51B7718, 0xDAC8A0, 0x46EA5B8, 0x10000),
    (2, 6, 0x5B3BB60, 0x5B4BB60, 0x5B4BB60, 0x310, 0x310, 8),
    (0x6474E550, 4, 0x51A09E4, 0x51A09E4, 0x51A09E4, 0xAD4, 0xAD4, 4),
    (0x6474E551, 6, 0, 0, 0, 0, 0, 16),
    (0x6474E552, 4, 0x51A7718, 0x51B7718, 0x51B7718, 0xA098E8, 0xA098E8, 1),
)
# SHA-256 of the four 184-byte rows at VA 0x05993618, also checked without an official file.
OPTION_TABLE_SHA256 = "1b6e3a5833cb823df686393103f393a5b7a946e3d404661acba41bbbf3717f9d"
CP_BASE = 0x108000


def _read(path, conflicts, *, size=None, optional=False):
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            conflicts.append({"file": path.name, "code": "not_regular_file"})
            return None
        if size is not None and info.st_size != size:
            conflicts.append({"file": path.name, "code": "size_mismatch",
                              "expected": size, "actual": info.st_size})
            return None
        data = path.read_bytes()
        if len(data) != info.st_size:
            conflicts.append({"file": path.name, "code": "size_changed_during_read"})
            return None
        return data
    except FileNotFoundError:
        if not optional or path.is_symlink():
            conflicts.append({"file": path.name, "code": "missing_file"})
    except OSError as exc:
        conflicts.append({"file": path.name, "code": "read_error", "errno": exc.errno})
    return None


def _expect(data, filename, site, offset, expected, conflicts, *, va=None, code="preimage_mismatch"):
    actual = data[offset:offset + len(expected)]
    if actual != expected:
        error = {"file": filename, "code": code, "site": site, "offset": hex(offset),
                 "expected": expected.hex(), "actual": actual.hex()}
        if va is not None:
            error["va"] = hex(va)
        conflicts.append(error)


def _hooks(data, filename, hooks, conflicts):
    sites = []
    base = CP_BASE if filename == CP else 0
    field = "preimage" if filename == CP else "before_hex"
    for hook in hooks:
        va = int(hook["va"], 16)
        off = va - base  # All AP hooks are in the identity-mapped first PT_LOAD.
        expected = bytes.fromhex(hook[field])
        if len(expected) != 4 or not 0 <= off <= len(data) - 4:
            raise ValueError(f"Invalid {filename} hook map entry: {hook['id']}")
        _expect(data, filename, hook["id"], off, expected, conflicts, va=va,
                code="hook_preimage_mismatch")
        sites.append((off, off + 4, hook["id"]))
    if len(sites) != (14 if filename == CP else 45) or len({s[0] for s in sites}) != len(sites):
        raise ValueError(f"Incomplete or duplicate {filename} hook map")
    return sites


def _ap_layout(data, conflicts):
    _expect(data, AP, "ELF64 little-endian", 0, b"\x7fELF\x02\x01\x01", conflicts)
    _expect(data, AP, "AArch64 ET_DYN", 16, struct.pack("<HHI", 3, 183, 1), conflicts)
    _expect(data, AP, "Ehdr.e_phoff", 32, struct.pack("<Q", 64), conflicts)
    _expect(data, AP, "Ehdr.e_shoff", 40, struct.pack("<Q", 0x5F540E8), conflicts)
    _expect(data, AP, "Ehdr.layout", 52, struct.pack("<6H", 64, 56, 6, 64, 27, 26), conflicts)
    for index, header in enumerate(AP_PHDRS):
        off = 64 + 56 * index
        _expect(data, AP, f"PHDR[{index}]", off, struct.pack("<II6Q", *header), conflicts)
        kind, _, _, va, _, _, memsz, _ = struct.unpack_from("<II6Q", data, off)
        if kind == 1 and va < 0x51B7000 and va + memsz > 0x51A8000:
            conflicts.append({"file": AP, "code": "va_gap_occupied", "site": f"PHDR[{index}]",
                              "va_start": "0x51a8000", "va_end": "0x51b7000"})
    # Section 6 must still describe the 24-byte Elf64_Rela array at its original offset.
    _expect(data, AP, ".rela.dyn header", 0x5F540E8 + 6 * 64,
            struct.pack("<II4QII2Q", 0x41, 4, 2, 0xF958, 0xF958, 0x1648488, 2, 0, 8, 24), conflicts)
    _expect(data, AP, ".rela.dyn name", 0x5F53FF8 + 0x41, b".rela.dyn\0", conflicts)


def _check_ap(data, anchors, conflicts):
    _ap_layout(data, conflicts)
    sites = _hooks(data, AP, anchors["hooks"], conflicts)
    sites.extend([(32, 40, "Ehdr.e_phoff"), (56, 58, "Ehdr.e_phnum")])
    leaf = anchors["leaf33"]
    count = int(leaf["count_off"], 16)
    _expect(data, AP, "leaf33.count", count, struct.pack("<I", 4), conflicts)
    sites.append((count, count + 4, "leaf33.count"))
    # The second PT_LOAD maps data at VA = file offset + 0x10000.
    table = 0x5993618 - 0x10000
    digest = hashlib.sha256(data[table:table + 4 * 184]).hexdigest()
    if digest != OPTION_TABLE_SHA256:
        conflicts.append({"file": AP, "code": "option_table_mismatch", "offset": hex(table),
                          "va": "0x5993618", "expected": OPTION_TABLE_SHA256, "actual": digest})
    offsets = [int(rel["rela_file_off"], 16) for rel in leaf["relas"]]
    if offsets != [0xE35FA8, 0xE35FD8, 0xE35FF0, 0xE36008]:
        raise ValueError("Unexpected Leaf 33 relocation map")
    for off, rel in zip(offsets, leaf["relas"]):
        name = rel["name"]
        va, addend = int(rel["r_offset"], 16), int(rel["orig_addend"], 16)
        ptr = va - 0x10000
        _expect(data, AP, name + ".rela.dyn", off, struct.pack("<QQq", va, 0x403, addend), conflicts)
        _expect(data, AP, name + ".data", ptr, struct.pack("<Q", addend), conflicts, va=va)
        sites.extend([(off + 16, off + 24, name + ".addend"), (ptr, ptr + 8, name + ".data")])
    return sites


def _check_cp(data, anchors, conflicts):
    sites = _hooks(data, CP, anchors["hooks"], conflicts)
    for site, va, expected in (
        ("mmu_boot_wx_wrapper", 0x610B44, "342700eb"),
        ("mmu_stock_rw_1", 0x610B2C, "0c50a0e3"),
        ("mmu_stock_rw_2", 0x612E50, "0c30a0e3"),
    ):
        off = va - CP_BASE
        _expect(data, CP, site, off, bytes.fromhex(expected), conflicts, va=va)
        sites.append((off, off + 4, site))
    for site, va, limit in (
        ("text_rodata", 0x11B800, 0x11CE00),
        ("bss", 0x11D000, 0x11D400),
        ("boot_wrapper", 0xC2F3E0, 0xC2F490),
    ):
        start, end = va - CP_BASE, limit - CP_BASE
        sites.append((start, end, site))
        dirty = [i for i in range(start, end) if data[i]]
        if dirty:
            first = dirty[0]
            conflicts.append({"file": CP, "code": "nonzero_cave", "site": site,
                              "offset": hex(first), "va": hex(first + CP_BASE),
                              "actual": hex(data[first]), "nonzero_bytes": len(dirty)})
    return sites


def _diff_spans(data, original, distance):
    """Skip equal blocks in C. Match each scanner's inclusive byte-distance convention."""
    spans = []
    total = 0
    block = 8192
    for start in range(0, len(data), block):
        left, right = data[start:start + block], original[start:start + block]
        if left == right:
            continue
        for index, (actual, stock) in enumerate(zip(left, right), start):
            if actual == stock:
                continue
            total += 1
            if not spans or index - (spans[-1][1] - 1) > distance:
                spans.append([index, index + 1])
            else:
                spans[-1][1] = index + 1
    return total, spans


def _check_binary(data, name, official, expected, conflicts):
    side = "ap" if name == AP else "cp"
    anchors = json.loads(MAPS[side].read_text(encoding="utf-8"))
    check = _check_ap if name == AP else _check_cp
    sites = check(data, anchors, conflicts)
    result = {"hook_count": len(anchors["hooks"]), "diff_span_count": None,
              "diff_spans": None, "total_diff_bytes": None, "overlaps": None}
    original = _read(official / name, conflicts, size=expected["size"], optional=True)
    if original is None:
        return result
    digest = hashlib.sha256(original).hexdigest()
    if digest != expected["sha256"]:
        conflicts.append({"file": name, "code": "official_hash_mismatch",
                          "expected": expected["sha256"], "actual": digest})
        return result
    # AP allows 64 equal bytes between changes. CP allows a distance of 64 bytes.
    total, spans = _diff_spans(data, original, 65 if name == AP else 64)
    overlaps = []
    for left, right, site in sites:
        for start, end in spans:
            if start >= right:
                break
            if end > left:
                overlap = {"site": site, "offset": hex(max(left, start)), "end": hex(min(right, end))}
                overlaps.append(overlap)
                conflicts.append({"file": name, "code": "patch_overlap", **overlap})
    result.update(total_diff_bytes=total, diff_span_count=len(spans), overlaps=overlaps,
                  diff_spans=[{"off_start": hex(a), "off_end": hex(b)} for a, b in spans])
    return result


def _target_slots(data, filename, conflicts):
    # Inspect the index even if a new pointer is malformed and the full parser will reject it.
    image = filename == IMAGE
    kind = "image" if image else "string"
    slots = range(7808, 7826) if image else range(998, 1004)
    # Edited banks can grow, but both formats store whole 32-bit words.
    if len(data) < 16 or len(data) % 4:
        conflicts.append({"file": filename, "code": "size_mismatch",
                          "expected": "at least 16 bytes, multiple of 4", "actual": len(data)})
    if len(data) < 16:
        return
    packed = struct.unpack_from("<I", data, 12)[0]
    count = packed & 0x1FFF if image else packed // 0x1001
    if count < slots.stop or len(data) < 16 + 2 * count:
        conflicts.append({"file": filename, "code": "target_slots_missing", "count": count})
        return
    for slot in slots:
        off = 16 + 2 * slot
        word = struct.unpack_from("<H", data, off)[0]
        if word != 0xFFFF:
            resource_id = (0x02000000 if image else 0x0200A000) + slot
            conflicts.append({"file": filename, "code": f"{kind}_slot_occupied",
                              "slot": slot, "resource_id": f"0x{resource_id:08X}",
                              "offset": hex(off), "word": hex(word)})


def _check_image(data, conflicts):
    _target_slots(data, IMAGE, conflicts)
    try:
        count, base, rows = parse_uxd_records(data)
    except ValueError as exc:
        conflicts.append({"file": IMAGE, "code": "invalid_uxd", "detail": str(exc)})
        return {}
    occupied = {row["index"]: row for row in rows}
    donor = occupied.get(0)
    if donor is None:
        conflicts.append({"file": IMAGE, "code": "missing_donor", "slot": 0})
    else:
        start = donor["payload"]
        if (donor["bytes"] < 360 or start % 4 or start < base
                or (start + 360 - base) // 4 >= 0xFFFF):
            conflicts.append({"file": IMAGE, "code": "invalid_donor", "slot": 0,
                              "offset": hex(start), "bytes": donor["bytes"]})
        # The resource builder clears the entire old payload, including any shared tail.
        end = start + donor["bytes"]
        for row in rows:
            ranges = [(row["offset"], row["descriptor_bytes"])]
            if row["index"] != 0:
                ranges.append((row["payload"], row["bytes"]))
            for offset, length in ranges:
                if max(start, offset) < min(end, offset + length):
                    conflicts.append({"file": IMAGE, "code": "donor_overlap", "slot": row["index"],
                                      "offset": hex(max(start, offset))})
    return {"count": count, "donor": donor,
            "occupied_custom_look_slots": [i for i in (7838, 7839) if i in occupied]}


def _check_strings(root, spec, report):
    conflicts = report["conflicts"]
    looks = {}
    report["strings"] = {"count": 0, "occupied_custom_look_slots": looks}
    report["string_baseline_table_sha256"] = None
    try:
        directory = find_string_uxc_dir(root)
    except (OSError, ValueError) as exc:
        conflicts.append({"file": "string_*.uxc", "code": "language_filenames", "detail": str(exc)})
        return
    table = {}
    for name in sorted(STRING_UXC_NAMES):
        data = _read(directory / name, conflicts)
        if data is None:
            continue
        table[name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        _target_slots(data, name, conflicts)
        try:
            _, _, id_base, entries = parse_string_uxc(data)
        except ValueError as exc:
            conflicts.append({"file": name, "code": "invalid_string_uxc", "detail": str(exc)})
            continue
        if id_base != 0x1E00A000:
            conflicts.append({"file": name, "code": "string_id_base_mismatch", "actual": hex(id_base)})
        occupied = [i for i in range(0xB2C, 0xB32) if i in entries]
        if occupied:
            looks[name] = occupied
    report["strings"]["count"] = len(table)
    if len(table) == 68:
        report["string_baseline_table_sha256"] = language_table_sha256(table)
        try:
            validate_language_table(spec, table, "custom_201")
        except ValueError as exc:
            conflicts.append({"file": "string_*.uxc", "code": "invalid_table", "detail": str(exc)})


def _classify(spec, report):
    if report["conflicts"]:
        return "conflict_blocked"
    for name in ("stock_201", "dev_custom_looks_201"):
        config = get_profile_config(spec, name)
        if report["string_baseline_table_sha256"] != config["string_baseline_table_sha256"]:
            continue
        if all(config["core_hashes"][key] == rec for key, rec in report["core_hashes"].items()):
            return name
    return "compatible_custom_201"


def run_preflight(baseline_dir: Path, official_dir: Path | None = None,
                  spec_path: Path = SPEC_PATH) -> dict:
    """Classify actual local files without trusting a supplied baseline manifest."""
    spec = load_spec(spec_path)
    official = Path(spec["paths"]["official_extracted_dir"]) if official_dir is None else official_dir
    stock = get_profile_config(spec, "stock_201")["core_hashes"]
    conflicts = []
    hashes = {}
    report = {"live_device_enabled": False, "conflicts": conflicts, "core_hashes": hashes}
    if spec.get("live_device_enabled") is not False:
        conflicts.append({"file": spec_path.name, "code": "offline_lock_required"})
    for key in CORE:
        name = Path(key).name
        expected = stock[key]
        size = None if name == IMAGE else expected["size"]
        data = _read(baseline_dir / name, conflicts, size=size, optional=name == "bootin.elf")
        if data is None:
            continue
        digest = hashlib.sha256(data).hexdigest()
        hashes[key] = {"size": len(data), "sha256": digest}
        if name in (AP, CP):
            side = "ap" if name == AP else "cp"
            report[side] = _check_binary(data, name, official, expected, conflicts)
        elif name == IMAGE:
            report["image"] = _check_image(data, conflicts)
        elif name in ("av-cam.bin", "libmpr.so") and digest != expected["sha256"]:
            conflicts.append({"file": name, "code": "hash_mismatch",
                              "expected": expected["sha256"], "actual": digest})
    _check_strings(baseline_dir, spec, report)
    report["target_count"] = len(hashes) - int("/usr/bin/bootin.elf" in hashes) + report["strings"]["count"]
    report["classification"] = _classify(spec, report)
    return report


def _markdown(report):
    lines = ["# ILCE-7CM2 2.01 offline preflight", "", f"**{report['classification']}**", "",
             f"Targets read {report['target_count']}/73. Live device access disabled.",
             f"String table SHA-256 `{report['string_baseline_table_sha256']}`", "",
             f"## Conflicts ({len(report['conflicts'])})"]
    for conflict in report["conflicts"]:
        lines.append("- `" + json.dumps(conflict).replace("`", r"\u0060") + "`")
    for side in ("ap", "cp"):
        spans = report.get(side, {}).get("diff_spans")
        lines.extend(["", f"## {side.upper()} differences from stock", ""])
        if spans is None:
            lines.append("Comparison unavailable.")
            continue
        lines.append(f"{len(spans)} coalesced file ranges, end exclusive.")
        lines.extend(f"- `[{s['off_start']}, {s['off_end']})`" for s in spans)
    lines.extend(["", "## Occupied custom-look slots", "",
                  f"Image {report.get('image', {}).get('occupied_custom_look_slots', 'unavailable')}"])
    for name, slots in report["strings"]["occupied_custom_look_slots"].items():
        lines.append(f"- `{name}` {slots}")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-dir", type=Path, required=True)
    parser.add_argument("--official-dir", type=Path,
                        default=Path(load_spec()["paths"]["official_extracted_dir"]))
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--md-out", type=Path)
    args = parser.parse_args(argv)
    protected = (args.baseline_dir, args.official_dir, WORKSPACE / "backups",
                 WORKSPACE / "extracted", WORKSPACE / "refs")
    outputs = set()
    try:
        for path in (args.json_out, args.md_out):
            if path is None:
                continue
            check_output(path)
            dest = path.resolve()
            if (dest in outputs or dest in (SPEC_PATH, *MAPS.values())
                    or any(dest.is_relative_to(root.resolve()) for root in protected)):
                parser.error("Report paths must be distinct and outside the input directories")
            outputs.add(dest)
        report = run_preflight(args.baseline_dir, args.official_dir)
        text = json.dumps(report, indent=2) + "\n"
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            write_output(args.json_out, text)
        else:
            print(text, end="")
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            write_output(args.md_out, _markdown(report))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 2 if report["classification"] == "conflict_blocked" else 0


if __name__ == "__main__":
    raise SystemExit(main())
