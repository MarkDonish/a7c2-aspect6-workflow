#!/usr/bin/env python3
"""Offline Capstone disassembly & binary layout proof for Sony A7C II 2.01 cpapp-b.bin.

Never imports USB/PMCA and never modifies inputs under backups/ or extracted/.
Proves every address, struct offset, register, ISA mode, zero cave, MMU patch,
existing difference spans, and all 14 hook sites against the selected baseline.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_THUMB,
    Cs,
)

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

RE_DIR = Path(__file__).resolve().parent
WORKSPACE = RE_DIR.parents[2]
sys.path.insert(0, str(WORKSPACE / "aspect6/config"))
from offline_paths import SPEC_PATH, check_output, load_spec, write_output  # noqa: E402

_input_paths = load_spec()["paths"]
LIVE_CP = Path(_input_paths["live_baseline_dir"]) / "cpapp-b.bin"
ORIG_CP = Path(_input_paths["official_extracted_dir"]) / "cpapp-b.bin"
LIVE_AVCAM = Path(_input_paths["live_baseline_dir"]) / "av-cam.bin"
OUT_JSON = RE_DIR / "cp_a7c2_201_map.json"

CP_BASE_VA = 0x00108000
AVCAM_BASE_VA = 0xFFFFFFC001000000
EXPECTED_CP_SIZE = 18090880
EXPECTED_CP_SHA256 = "3b2454be230f7b155a986651336c628de7d3172dddf6b7bbcd7da064d6f2600b"
EXPECTED_AVCAM_SIZE = 13797088
EXPECTED_AVCAM_SHA256 = "90343f5f2edc0393ad8809d907cfe648dfd3a82ce0ef39cf06167929d8955096"
ASPECT6_LIVE_DEVICE_ENABLED = False
DEFAULT_PROFILE = "dev_custom_looks_201"
PROFILES = (DEFAULT_PROFILE, "stock_201", "custom_201")
STOCK_SHA256 = "f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428"


def cli_args(description: str) -> dict:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--profile", choices=PROFILES, default=DEFAULT_PROFILE)
    parser.add_argument("--baseline-dir", type=Path)
    parser.add_argument("--out-dir", type=Path)
    return vars(parser.parse_args())


def resolve_profile(spec: dict, profile: str, baseline_dir: Path | None) -> tuple[Path, str | None]:
    if profile not in PROFILES:
        raise ValueError(f"Unknown CP profile: {profile!r}")
    if ASPECT6_LIVE_DEVICE_ENABLED or spec["live_device_enabled"] is not False:
        raise RuntimeError("Only offline CP scans are supported")
    config = spec.get("profiles", {}).get(profile) or {}
    key = "/cp/cpapp-b.bin"
    if profile == DEFAULT_PROFILE:
        default = spec["paths"]["live_baseline_dir"]
        expected = EXPECTED_CP_SHA256
        assert spec["live_baseline_hashes"][key]["size"] == EXPECTED_CP_SIZE
        assert spec["live_baseline_hashes"][key]["sha256"] == expected
    else:
        default = config.get("default_baseline_dir", "backups/stock_201_20261028/original")
        expected = STOCK_SHA256 if profile == "stock_201" else None
    if expected and config.get("core_hashes", {}).get(key, {}).get("sha256", expected) != expected:
        raise ValueError("Inconsistent cpapp-b.bin profile hash")
    root = WORKSPACE / os.environ.get("ASPECT6_DATA_ROOT", ".")
    return (baseline_dir or root / default) / LIVE_CP.name, expected


def output_dir(profile: str, out_dir: Path | None) -> Path | None:
    if profile not in PROFILES:
        raise ValueError(f"Unknown CP profile: {profile!r}")
    if out_dir is None and profile != DEFAULT_PROFILE:
        return RE_DIR.parent / f"out_{profile}"
    return out_dir


def disasm_range(md: Cs, data: bytes, base_va: int, start_va: int, end_va: int) -> list[dict]:
    off_s = start_va - base_va
    off_e = end_va - base_va
    out = []
    for ins in md.disasm(data[off_s:off_e], start_va):
        out.append({
            "va": hex(ins.address),
            "off": hex(ins.address - base_va),
            "bytes": ins.bytes.hex(),
            "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
            "text": f"0x{ins.address:08x}: {ins.mnemonic} {ins.op_str}".strip(),
        })
    return out


def find_insn(insns: list[dict], mnemonic: str, op_substr: str = "", va: int | None = None) -> dict | None:
    for item in insns:
        if va is not None and int(item["va"], 16) != va:
            continue
        if item["mnemonic"] == mnemonic and (not op_substr or op_substr in item["op_str"]):
            return item
    return None


def compute_diff_spans(live: bytes, orig: bytes, coalesce_gap: int = 64) -> tuple[list[int], list[dict]]:
    assert len(live) == len(orig)
    diff_offsets = []
    for start in range(0, len(live), 65536):
        block = live[start:start + 65536]
        if block != orig[start:start + 65536]:
            diff_offsets.extend(i for i, value in enumerate(block, start) if value != orig[i])
    spans: list[dict] = []
    if diff_offsets:
        s = e = diff_offsets[0]
        for idx in diff_offsets[1:]:
            if idx - e <= coalesce_gap:
                e = idx
            else:
                spans.append({
                    "off_start": hex(s),
                    "off_end": hex(e + 1),
                    "va_start": hex(s + CP_BASE_VA),
                    "va_end": hex(e + 1 + CP_BASE_VA),
                    "span_bytes": (e + 1) - s,
                })
                s = e = idx
        spans.append({
            "off_start": hex(s),
            "off_end": hex(e + 1),
            "va_start": hex(s + CP_BASE_VA),
            "va_end": hex(e + 1 + CP_BASE_VA),
            "span_bytes": (e + 1) - s,
        })
    return diff_offsets, spans


def scan_bl_callers(data: bytes, target_va: int) -> list[int]:
    hits = []
    for off in range(0, len(data) - 4, 2):
        hw1, hw2 = struct.unpack_from("<HH", data, off)
        if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000:
            s = (hw1 >> 10) & 1
            j1 = (hw2 >> 13) & 1
            j2 = (hw2 >> 11) & 1
            i1 = 1 ^ (j1 ^ s)
            i2 = 1 ^ (j2 ^ s)
            imm25 = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
            if s:
                imm25 -= 1 << 25
            if (CP_BASE_VA + off + 4 + imm25) == target_va:
                hits.append(CP_BASE_VA + off)
    return hits


def scan_input(write_files: bool, profile: str, baseline_dir: Path | None,
               out_dir: Path | None) -> tuple[bytes, dict]:
    """Use one immutable snapshot for every check and the subsequent build."""
    spec = load_spec(SPEC_PATH)
    source, expected = resolve_profile(spec, profile, baseline_dir)
    dest = output_dir(profile, out_dir)
    map_path = OUT_JSON if dest is None else dest / OUT_JSON.name
    if write_files and dest is not None:
        check_output(dest, directory=True)
        protected = (LIVE_CP.parent, ORIG_CP.parent, WORKSPACE / "backups",
                     WORKSPACE / "extracted", WORKSPACE / "refs", RE_DIR)
        resolved = dest.resolve()
        if (resolved == source.resolve().parent or any(resolved.is_relative_to(p.resolve()) for p in protected)
                or (profile != DEFAULT_PROFILE and resolved == RE_DIR.parent / "out")):
            raise ValueError("CP output overlaps a protected directory")
    assert spec["live_baseline_hashes"]["/system/av-cam.bin"]["size"] == EXPECTED_AVCAM_SIZE
    assert spec["live_baseline_hashes"]["/system/av-cam.bin"]["sha256"] == EXPECTED_AVCAM_SHA256

    if not source.is_file() or source.stat().st_size != EXPECTED_CP_SIZE:
        raise ValueError("Invalid cpapp-b.bin size")
    live = source.read_bytes()
    orig = ORIG_CP.read_bytes()
    avcam_path = source.with_name(LIVE_AVCAM.name)
    if not avcam_path.exists() and profile != DEFAULT_PROFILE:
        avcam_path = ORIG_CP.with_name(LIVE_AVCAM.name)
    avcam = avcam_path.read_bytes()

    assert len(live) == EXPECTED_CP_SIZE
    live_sha = hashlib.sha256(live).hexdigest()
    if expected is not None and live_sha != expected:
        raise ValueError(f"Unsupported cpapp-b.bin preimage for {profile}")
    if hashlib.sha256(orig).hexdigest() != STOCK_SHA256 or spec["official_baseline_hashes"]["cpapp-b.bin"] != STOCK_SHA256:
        raise ValueError("Unrecognized official cpapp-b.bin preimage")
    assert len(orig) == EXPECTED_CP_SIZE
    assert len(avcam) == EXPECTED_AVCAM_SIZE
    assert hashlib.sha256(avcam).hexdigest() == EXPECTED_AVCAM_SHA256

    md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md_thm = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md_a64 = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

    # 1. Custom-look diff spans (live vs official)
    diff_offsets, diff_spans = compute_diff_spans(live, orig, coalesce_gap=64)
    if profile == "stock_201":
        assert not diff_spans, "Stock cpapp-b.bin differs from official"
    elif profile == DEFAULT_PROFILE:
        assert len(diff_spans) == 37
        assert live[0x008000:0x008004] == b"A7L6"
        assert diff_spans[0]["off_start"] == "0x8000" and diff_spans[0]["off_end"] == "0x9c9a"
        assert any(s["off_start"] == "0xb27490" for s in diff_spans)
        assert any(s["off_start"] == "0x1100b84" for s in diff_spans)

    # 2. Zero caves for .text/.rodata, .bss, and W^X .boot_wrapper
    text_cave = (0x0011B800, 0x0011CE00)
    bss_cave = (0x0011D000, 0x0011D400)
    boot_wrapper_cave = (0x00C2F3E0, 0x00C2F490)
    for va_s, va_e in (text_cave, bss_cave, boot_wrapper_cave):
        off_s, off_e = va_s - CP_BASE_VA, va_e - CP_BASE_VA
        assert not any(live[off_s:off_e]), f"Cave 0x{va_s:x}..0x{va_e:x} is not all-zero"

    # 3. Stock MMU RW- (0xc) preserved at 0x00610b2c & 0x00612e50; hook BL at 0x00610b44
    mmu1_insns = disasm_range(md_arm, live, CP_BASE_VA, 0x00610B20, 0x00610B4C)
    mmu2_insns = disasm_range(md_arm, live, CP_BASE_VA, 0x00612E48, 0x00612E84)
    mmu_helper_insns = disasm_range(md_arm, live, CP_BASE_VA, 0x0061A81C, 0x0061A8A8)
    m1 = find_insn(mmu1_insns, "mov", "r5, #0xc", va=0x00610B2C)
    m1_bl = find_insn(mmu1_insns, "bl", "#0x61a81c", va=0x00610B44)
    m2 = find_insn(mmu2_insns, "mov", "r3, #0xc", va=0x00612E50)
    assert m1 is not None and m1["bytes"] == "0c50a0e3"
    assert m1_bl is not None and m1_bl["bytes"] == "342700eb"
    assert m2 is not None and m2["bytes"] == "0c30a0e3"
    assert find_insn(mmu1_insns, "bl", "#0x61a81c") is not None
    assert find_insn(mmu2_insns, "bl", "#0x61a81c") is not None
    assert find_insn(mmu_helper_insns, "ands", "r3, r0, #1") is not None
    assert find_insn(mmu_helper_insns, "ands", "r7, r0, #2") is not None
    assert find_insn(mmu_helper_insns, "ands", "r4, r0, #4") is not None

    # 4. Native callees: ARM vs Thumb proof
    callees = {}
    for name, va, mode, expect_mnem, expect_op in [
        ("native_memcpy", 0x0061E60C, "ARM", "push", "{r0, lr}"),
        ("native_heif_memcpy", 0x0061E84C, "ARM", "cmp", "r0, r1"),
        ("native_bzero", 0x0061ED00, "ARM", "mov", "r2, r1"),
        ("native_capture_copy", 0x004714AC, "THUMB", "push", "{r4, r5, r6, r7, lr}"),
        ("native_get_image_size", 0x004A82F4, "THUMB", "push", "{r4, r5, r6, r7, lr}"),
        ("native_pool_release", 0x004796A8, "THUMB", "push", "{r4, r6, r7, lr}"),
        ("native_prereview_format", 0x004B0A78, "THUMB", "push", "{r4, r5, r6, r7, lr}"),
    ]:
        md = md_arm if mode == "ARM" else md_thm
        insns = disasm_range(md, live, CP_BASE_VA, va, va + 0x20)
        assert insns[0]["mnemonic"] == expect_mnem and insns[0]["op_str"] == expect_op, (
            f"Callee {name} prologue mismatch: {insns[0]}"
        )
        callees[name] = {
            "va": hex(va),
            "call_addr": hex(va if mode == "ARM" else (va | 1)),
            "isa": mode,
            "requires_arm_veneer": mode == "ARM",
            "prologue": insns[:4],
            "status": "PROVEN",
        }

    # 5. Globals & Struct Offsets proofs
    # GFW_CONFIG (0x0165a720) & aspect +0xe0
    gfw_getter_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x008DB1B8, 0x008DB1C4)
    assert find_insn(gfw_getter_insns, "movw", "#0xa720") is not None
    assert find_insn(gfw_getter_insns, "movt", "#0x165") is not None
    assert find_insn(gfw_getter_insns, "bx", "lr") is not None

    # Hook 1: cp_select (0x003561ea)
    h1_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x003561CC, 0x00356200)
    assert find_insn(h1_insns, "movw", "r5, #0xa720") is not None
    assert find_insn(h1_insns, "movt", "r5, #0x165") is not None
    assert find_insn(h1_insns, "ldrb", "r1, [r4, #8]") is not None
    h1_patch = find_insn(h1_insns, "str.w", "r1, [r5, #0xe0]", va=0x003561EA)
    assert h1_patch is not None and h1_patch["bytes"] == "c5f8e010"

    # GFW_MANAGER_REQ (0x0171f4d8), GFW_SNAPSHOT (0x0171f500 = +0x28), length=0xd64
    gfw_req_set_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00B0DE6E, 0x00B0DEE6)
    assert find_insn(gfw_req_set_insns, "movw", "r4, #0xf4d8") is not None
    assert find_insn(gfw_req_set_insns, "movt", "r4, #0x171") is not None
    assert find_insn(gfw_req_set_insns, "str", "r6, [r4]") is not None

    gfw_snap_fn_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00B0E1A4, 0x00B0E1DC)
    assert find_insn(gfw_snap_fn_insns, "movw", "r4, #0xf4d8") is not None
    assert find_insn(gfw_snap_fn_insns, "movt", "r4, #0x171") is not None
    assert find_insn(gfw_snap_fn_insns, "ldr", "r3, [r4]") is not None
    assert find_insn(gfw_snap_fn_insns, "add.w", "r0, r4, #8", va=0x00B0E1D2) is not None

    # Hook 2: freeze_copy (0x00b0e0b6) and callers of 0x00b0e074
    freeze_callers = scan_bl_callers(live, 0x00B0E074)
    assert freeze_callers == [0x004BFB12, 0x00B21C3C]
    for cva in freeze_callers:
        cinsns = disasm_range(md_thm, live, CP_BASE_VA, cva - 0x2C, cva + 0x08)
        assert find_insn(cinsns, "bl", "#0x8db1b8") is not None

    h2_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00B0E074, 0x00B0E0C0)
    assert find_insn(h2_insns, "movw", "r4, #0xf4d8") is not None
    assert find_insn(h2_insns, "mov", "r6, r1") is not None
    assert find_insn(h2_insns, "movt", "r4, #0x171") is not None
    assert find_insn(h2_insns, "ldr", "r1, [r4]") is not None
    assert find_insn(h2_insns, "add.w", "r0, r4, #0x28") is not None
    assert find_insn(h2_insns, "mov", "r1, r6") is not None
    assert find_insn(h2_insns, "movw", "r2, #0xd64") is not None
    h2_patch = find_insn(h2_insns, "blx", "#0x61e60c", va=0x00B0E0B6)
    assert h2_patch is not None and h2_patch["bytes"] == "10f7aae2"

    # Hook 3: capture_copy (0x00b0c468)
    h3_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00B0C41E, 0x00B0C472)
    assert find_insn(h3_insns, "movw", "r0, #0x5c04") is not None
    assert find_insn(h3_insns, "bl", "#0xb0e1a4") is not None
    assert find_insn(h3_insns, "add.w", "fp, r4, #0x20") is not None
    assert find_insn(h3_insns, "add.w", "r8, r6, #0x20") is not None
    assert find_insn(h3_insns, "mov", "r1, r8") is not None
    assert find_insn(h3_insns, "mov", "r0, fp") is not None
    h3_patch = find_insn(h3_insns, "bl", "#0x4714ac", va=0x00B0C468)
    assert h3_patch is not None and h3_patch["bytes"] == "65f520f0"

    # Check native_capture_copy copies [r1+0xe0] -> [r0+4] (i.e. GFW_SNAPSHOT+0xe0 -> task+0x24)
    ncap_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x004714AC, 0x00471504)
    assert find_insn(ncap_insns, "ldr.w", "r2, [r1, #0xe0]") is not None
    assert find_insn(ncap_insns, "str", "r2, [r0, #4]") is not None

    # Hook 4: capture_clone_copy (0x00b0c99e)
    h4_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00B0C960, 0x00B0C9A4)
    assert find_insn(h4_insns, "ldr", "r0, [fp, #4]!") is not None
    assert find_insn(h4_insns, "add.w", "r0, fp, #0x1c") is not None
    assert find_insn(h4_insns, "mov.w", "r2, #0x1e8") is not None
    assert find_insn(h4_insns, "add.w", "r1, r8, #0x20") is not None
    h4_patch = find_insn(h4_insns, "blx", "#0x61e60c", va=0x00B0C99E)
    assert h4_patch is not None and h4_patch["bytes"] == "11f736e6"

    # Hook 5 & 6: JPEG main (+0x6088 at 0x0048da90) & SCN (+0x60ec at 0x0048cf2e)
    h5_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x0048DA68, 0x0048DA98)
    assert find_insn(h5_insns, "movw", "r0, #0x6088") is not None
    assert find_insn(h5_insns, "movs", "r2, #0xc") is not None
    assert find_insn(h5_insns, "adds", "r1, r4, r0") is not None
    h5_patch = find_insn(h5_insns, "blx", "#0x61e60c", va=0x0048DA90)
    assert h5_patch is not None and h5_patch["bytes"] == "90f1bced"

    h6_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x0048CF0E, 0x0048CF36)
    assert find_insn(h6_insns, "movs", "r2, #0xc") is not None
    assert find_insn(h6_insns, "movw", "r0, #0x60ec") is not None
    assert find_insn(h6_insns, "adds", "r1, r4, r0") is not None
    h6_patch = find_insn(h6_insns, "blx", "#0x61e60c", va=0x0048CF2E)
    assert h6_patch is not None and h6_patch["bytes"] == "91f16eeb"

    # Also verify task+0x6088 layout (+0x6088..+0x6092)
    jgeom_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00486798, 0x004867D8)
    for off_imm in ("#0x6088", "#0x608a", "#0x608c", "#0x6090", "#0x6092"):
        assert find_insn(jgeom_insns, "movw", off_imm) is not None

    # Hook 7: Stage_ThmResize (0x00488570)
    h7_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00488474, 0x00488578)
    assert find_insn(h7_insns, "strh.w", "r3, [sp, #0x68]") is not None  # input[0] = sp+0x68
    assert find_insn(h7_insns, "strh.w", "r2, [sp, #0xf0]") is not None  # output[0] = sp+0xf0
    assert find_insn(h7_insns, "ldr", "r3, [r4, #0x3c]") is not None
    assert find_insn(h7_insns, "ands", "r5, r3, #4") is not None
    assert find_insn(h7_insns, "add", "r0, sp, #0x18") is not None
    assert find_insn(h7_insns, "movs", "r1, #0x20") is not None
    assert find_insn(h7_insns, "add.w", "r0, r0, #0x10c") is not None  # sp+0x124 -> -0xbc=0x68, -0x34=0xf0
    h7_patch = find_insn(h7_insns, "blx", "#0x61ed00", va=0x00488570)
    assert h7_patch is not None and h7_patch["bytes"] == "96f1c6eb"

    # Hooks 8, 9, 10, 11: Stage_Notify (0x004979e8, 0x00497a32, 0x00497abe, 0x00497c2c)
    notify_head_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x0049788A, 0x00497896)
    assert find_insn(notify_head_insns, "movw", "r0, #0x5c58") is not None
    assert find_insn(notify_head_insns, "add.w", "sb, r4, r0") is not None

    notify_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x004979BC, 0x00497AC4)
    assert find_insn(notify_insns, "movw", "r0, #0x5a88") is not None
    assert find_insn(notify_insns, "str.w", "r1, [r6, #0x1b0]") is not None
    h8_patch = find_insn(notify_insns, "bl", "#0x4a82f4", va=0x004979E8)
    assert h8_patch is not None and h8_patch["bytes"] == "10f084fc"
    assert find_insn(notify_insns, "movw", "r0, #0x5a90") is not None
    assert find_insn(notify_insns, "str.w", "r1, [r6, #0x1bc]") is not None
    h9_patch = find_insn(notify_insns, "bl", "#0x4a82f4", va=0x00497A32)
    assert h9_patch is not None and h9_patch["bytes"] == "10f05ffc"
    assert find_insn(notify_insns, "mov", "r1, sb") is not None
    assert find_insn(notify_insns, "mov.w", "r2, #0x23c") is not None
    assert find_insn(notify_insns, "add.w", "r0, r6, #0x1e8") is not None
    h10_patch = find_insn(notify_insns, "blx", "#0x61e84c", va=0x00497ABE)
    assert h10_patch is not None and h10_patch["bytes"] == "86f1c6ee"

    h11_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00497C28, 0x00497C50)
    h11_patch = find_insn(h11_insns, "movw", "r5, #0x5b24", va=0x00497C2C)
    assert h11_patch is not None and h11_patch["bytes"] == "45f62435"
    assert find_insn(h11_insns, "ldr", "r0, [r4, #0x3c]") is not None
    assert find_insn(h11_insns, "tst.w", "r0, #4") is not None

    # Cross-check HEIF packer in cpapp-b.bin AND HEIF unpacker in av-cam.bin
    cp_heif_pack = disasm_range(md_thm, live, CP_BASE_VA, 0x00B0D48C, 0x00B0D546)
    assert find_insn(cp_heif_pack, "strh.w", "r1, [r0, #0xcc]") is not None
    assert find_insn(cp_heif_pack, "strh.w", "r1, [r0, #0xec]") is not None
    assert find_insn(cp_heif_pack, "strh.w", "r1, [r0, #0x10c]") is not None

    av_heif_unpack = disasm_range(md_a64, avcam, AVCAM_BASE_VA, AVCAM_BASE_VA + 0x1F3268, AVCAM_BASE_VA + 0x1F3408)
    assert find_insn(av_heif_unpack, "ubfx", "w8, w8, #2, #1") is not None
    assert find_insn(av_heif_unpack, "add", "x1, x20, #0x2b4") is not None  # 0x1e8 + 0xcc = 0x2b4
    assert find_insn(av_heif_unpack, "add", "x1, x20, #0x2d4") is not None  # 0x1e8 + 0xec = 0x2d4
    assert find_insn(av_heif_unpack, "add", "x1, x20, #0x2f4") is not None  # 0x1e8 + 0x10c = 0x2f4

    # The native manager-release call has only a pool argument and stays stock.
    release_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00B0F8A2, 0x00B0F8AE)
    release = find_insn(release_insns, "bl", "#0x4796a8", va=0x00B0F8AA)
    assert release is not None and release["bytes"] == "69f5fdf6"

    # Hook 13: pool_reset (0x0047964c) & CAPTURE_POOL constants
    pool_caller = disasm_range(md_thm, live, CP_BASE_VA, 0x0047948C, 0x004794A0)
    assert find_insn(pool_caller, "movw", "r5, #0xec44") is not None
    assert find_insn(pool_caller, "movt", "r5, #0x110") is not None
    assert find_insn(pool_caller, "mov.w", "r2, #0x1ea") is not None  # 490
    h13_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00479580, 0x0047965C)
    assert find_insn(h13_insns, "mov", "sb, r0") is not None
    assert find_insn(h13_insns, "str.w", "r0, [sb, #0x10]") is not None  # base = 0x0110ec54
    assert find_insn(h13_insns, "strd", "r1, r1, [sb, #4]") is not None  # count = 0x0110ec48
    assert find_insn(h13_insns, "movw", "r3, #0x67b8") is not None  # stride = 0x67b8
    h13_i1 = find_insn(h13_insns, "movs", "r2, #0", va=0x0047964C)
    h13_i2 = find_insn(h13_insns, "str", "r2, [r0]", va=0x0047964E)
    assert h13_i1 is not None and h13_i2 is not None
    assert (h13_i1["bytes"] + h13_i2["bytes"]) == "00220260"

    # Hook 14 & 15: prereview 1005 (0x0049774a) & 1012 (0x004981a6)
    h14_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00497704, 0x00497752)
    assert find_insn(h14_insns, "ldr.w", "r8, [r4, #0x24]") is not None
    assert find_insn(h14_insns, "strd", "r6, r1, [sp, #0x18]") is not None  # args[6], args[7]
    assert find_insn(h14_insns, "strd", "r3, r1, [sp, #0x10]") is not None  # args[4], args[5]
    assert find_insn(h14_insns, "str", "r0, [sp, #0x20]") is not None       # args[8]
    assert find_insn(h14_insns, "stm.w", "lr, {r0, r3, r8, sl, fp}") is not None  # args[9] at sp+0x24
    h14_patch = find_insn(h14_insns, "bl", "#0x4b0a78", va=0x0049774A)
    assert h14_patch is not None and h14_patch["bytes"] == "19f095f9"

    h15_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x00498166, 0x004981AE)
    assert find_insn(h15_insns, "str.w", "fp, [sp, #0x24]") is not None    # args[9]
    assert find_insn(h15_insns, "str", "r0, [sp, #0x20]") is not None       # args[8]
    assert find_insn(h15_insns, "str", "r0, [sp, #0x1c]") is not None       # args[7]
    assert find_insn(h15_insns, "strd", "r0, r1, [sp, #0x14]") is not None  # args[5], args[6]
    h15_patch = find_insn(h15_insns, "bl", "#0x4b0a78", va=0x004981A6)
    assert h15_patch is not None and h15_patch["bytes"] == "18f067fc"

    # Confirm native_prereview_format reads [r7, #0x1c..#0x2c] (args[5..9] since r7 = caller_sp - 8)
    npre_insns = disasm_range(md_thm, live, CP_BASE_VA, 0x004B0A78, 0x004B0AC0)
    assert find_insn(npre_insns, "add", "r7, sp, #0xc") is not None
    assert find_insn(npre_insns, "ldr.w", "lr, [r7, #0x1c]") is not None
    assert find_insn(npre_insns, "ldr.w", "sb, [r7, #0x20]") is not None
    assert find_insn(npre_insns, "ldrd", "r8, r3, [r7, #0x24]") is not None
    assert find_insn(npre_insns, "ldrd", "fp, r6, [r7, #0x2c]") is not None

    # Build hook table and verify ZERO overlap with any diff byte or coalesced span
    hooks = [
        {"id": "01_cp_select", "va": "0x003561ea", "off": "0x024e1ea", "preimage": "c5f8e010", "replaced": "str.w r1, [r5, #0xe0]", "target": "aspect_cp_select_hook", "status": "PROVEN"},
        {"id": "02_freeze_copy", "va": "0x00b0e0b6", "off": "0x0a060b6", "preimage": "10f7aae2", "replaced": "blx #0x61e60c", "target": "aspect_freeze_copy", "status": "PROVEN"},
        {"id": "03_capture_copy", "va": "0x00b0c468", "off": "0x0a04468", "preimage": "65f520f0", "replaced": "bl #0x4714ac", "target": "aspect_capture_copy", "status": "PROVEN"},
        {"id": "04_capture_clone_copy", "va": "0x00b0c99e", "off": "0x0a0499e", "preimage": "11f736e6", "replaced": "blx #0x61e60c", "target": "aspect_capture_clone_copy", "status": "PROVEN"},
        {"id": "05_jpeg_main", "va": "0x0048da90", "off": "0x0385a90", "preimage": "90f1bced", "replaced": "blx #0x61e60c", "target": "aspect_jpeg_copy_hook", "status": "PROVEN"},
        {"id": "06_jpeg_scn", "va": "0x0048cf2e", "off": "0x0384f2e", "preimage": "91f16eeb", "replaced": "blx #0x61e60c", "target": "aspect_jpeg_copy_hook", "status": "PROVEN"},
        {"id": "07_thm_clear", "va": "0x00488570", "off": "0x0380570", "preimage": "96f1c6eb", "replaced": "blx #0x61ed00", "target": "aspect_thumbnail_clear_hook", "status": "PROVEN"},
        {"id": "08_notify_primary", "va": "0x004979e8", "off": "0x038f9e8", "preimage": "10f084fc", "replaced": "bl #0x4a82f4", "target": "aspect_notify_primary_hook", "status": "PROVEN"},
        {"id": "09_notify_secondary", "va": "0x00497a32", "off": "0x038fa32", "preimage": "10f05ffc", "replaced": "bl #0x4a82f4", "target": "aspect_notify_secondary_hook", "status": "PROVEN"},
        {"id": "10_heif_packet", "va": "0x00497abe", "off": "0x038fabe", "preimage": "86f1c6ee", "replaced": "blx #0x61e84c", "target": "aspect_heif_packet_hook", "status": "PROVEN"},
        {"id": "11_notify_release", "va": "0x00497c2c", "off": "0x038fc2c", "preimage": "45f62435", "replaced": "movw r5, #0x5b24", "target": "aspect_notify_release_hook", "status": "PROVEN"},
        {"id": "13_pool_reset", "va": "0x0047964c", "off": "0x037164c", "preimage": "00220260", "replaced": "movs r2, #0; str r2, [r0]", "target": "aspect_pool_reset_hook", "status": "PROVEN"},
        {"id": "14_prerev_1005", "va": "0x0049774a", "off": "0x038f74a", "preimage": "19f095f9", "replaced": "bl #0x4b0a78", "target": "aspect_prereview_formatter", "status": "PROVEN"},
        {"id": "15_prerev_1012", "va": "0x004981a6", "off": "0x03901a6", "preimage": "18f067fc", "replaced": "bl #0x4b0a78", "target": "aspect_prereview_formatter", "status": "PROVEN"},
    ]
    for h in hooks:
        va = int(h["va"], 16)
        off = va - CP_BASE_VA
        assert hex(off) == hex(int(h["off"], 16))
        assert live[off : off + 4].hex() == h["preimage"], f"Preimage mismatch at {h['id']}"

    write_ranges = [
        ("text_cave", text_cave[0] - CP_BASE_VA, text_cave[1] - CP_BASE_VA),
        ("bss_cave", bss_cave[0] - CP_BASE_VA, bss_cave[1] - CP_BASE_VA),
        ("boot_wrapper_cave", boot_wrapper_cave[0] - CP_BASE_VA, boot_wrapper_cave[1] - CP_BASE_VA),
        ("mmu_boot_bl_hook", 0x00610B44 - CP_BASE_VA, 0x00610B48 - CP_BASE_VA),
    ] + [(h["id"], int(h["va"], 16) - CP_BASE_VA, int(h["va"], 16) - CP_BASE_VA + 4) for h in hooks]

    for wname, ws, we in write_ranges:
        assert live[ws:we] == orig[ws:we], f"Write {wname} overlaps a changed byte"
        for sp in diff_spans:
            ss, se = int(sp["off_start"], 16), int(sp["off_end"], 16)
            assert max(ws, ss) >= min(we, se), (
                f"Write {wname} [0x{ws:x},0x{we:x}) overlaps span [0x{ss:x},0x{se:x})"
            )

    result = {
        "schema": "a7c2_cp_re_map_v1",
        "camera": spec["camera"],
        "binary": {
            "path": source.name,
            "size": EXPECTED_CP_SIZE,
            "sha256": live_sha,
            "base_va": hex(CP_BASE_VA),
        },
        "custom_look_preservation": {
            "official_cp_path": ORIG_CP.name,
            "total_diff_bytes": len(diff_offsets),
            "coalesced_gap_bytes": 64,
            "coalesced_span_count": len(diff_spans),
            "zero_overlap_with_aspect6_writes": True,
            "spans": diff_spans,
            "status": "PROVEN",
        },
        "caves": {
            "text_rodata": {
                "va_start": hex(text_cave[0]),
                "va_end": hex(text_cave[1]),
                "off_start": hex(text_cave[0] - CP_BASE_VA),
                "off_end": hex(text_cave[1] - CP_BASE_VA),
                "bytes": text_cave[1] - text_cave[0],
                "all_zero": True,
                "status": "PROVEN",
            },
            "bss": {
                "va_start": hex(bss_cave[0]),
                "va_end": hex(bss_cave[1]),
                "off_start": hex(bss_cave[0] - CP_BASE_VA),
                "off_end": hex(bss_cave[1] - CP_BASE_VA),
                "bytes": bss_cave[1] - bss_cave[0],
                "all_zero": True,
                "status": "PROVEN",
            },
            "boot_wrapper": {
                "va_start": hex(boot_wrapper_cave[0]),
                "va_end": hex(boot_wrapper_cave[1]),
                "off_start": hex(boot_wrapper_cave[0] - CP_BASE_VA),
                "off_end": hex(boot_wrapper_cave[1] - CP_BASE_VA),
                "bytes": boot_wrapper_cave[1] - boot_wrapper_cave[0],
                "all_zero": True,
                "status": "PROVEN",
            },
        },
        "mmu_boot_rwx_patches": [
            {
                "id": "mmu_boot_wx_wrapper",
                "va": "0x00610b44",
                "off": "0x508b44",
                "before_hex": "342700eb",
                "before_insn": "bl #0x61a81c",
                "helper_va": "0x0061a81c",
                "preserved_stock_rw_checks": [
                    {"va": "0x00610b2c", "hex": "0c50a0e3", "insn": "mov r5, #0xc"},
                    {"va": "0x00612e50", "hex": "0c30a0e3", "insn": "mov r3, #0xc"},
                ],
                "status": "PROVEN",
            },
        ],
        "callees": callees,
        "globals_and_offsets": {
            "GFW_CONFIG": {"va": "0x0165a720", "aspect_off": "0xe0", "status": "PROVEN"},
            "GFW_MANAGER_REQ": {"va": "0x0171f4d8", "req_id_off": "0x0", "snap_getter_ret": "0x0171f4e0", "status": "PROVEN"},
            "GFW_SNAPSHOT": {"va": "0x0171f500", "copy_len": "0xd64", "aspect_off": "0xe0", "status": "PROVEN"},
            "CAPTURE_POOL": {
                "va": "0x0110ec44",
                "count_va": "0x0110ec48",
                "base_va": "0x0110ec54",
                "max_count": 490,
                "stride": "0x67b8",
                "reset_reg": "r9",
                "status": "PROVEN",
            },
            "task_offsets": {
                "aspect": "0x24",
                "flags": "0x3c",
                "main_fmt": "0x5a88",
                "sub_fmt": "0x5a90",
                "request_id": "0x5c04",
                "heif_union": "0x5c58",
                "heif_union_len": "0x23c",
                "jpeg_main_geom": "0x6088",
                "jpeg_scn_geom": "0x60ec",
                "clone_copy_len": "0x1e8",
                "clone_task_sub": "0x20",
                "status": "PROVEN",
            },
            "thumbnail_pins": {
                "destination_stack": "sp+0x124",
                "length": "0x20",
                "input_delta": "-0xbc",
                "output_delta": "-0x34",
                "task_reg": "r4",
                "status": "PROVEN",
            },
            "heif_packet_layout": {
                "packet_dest_off": "0x1e8",
                "main_geom_dest_off": "0xcc",
                "sub_geom_dest_off": "0xec",
                "thm_geom_dest_off": "0x10c",
                "avcam_packet_main_off": "0x2b4",
                "avcam_packet_sub_off": "0x2d4",
                "avcam_packet_thm_off": "0x2f4",
                "status": "PROVEN",
            },
            "prereview": {
                "hook_1005_lr": "0x0049774f",
                "hook_1005_task_reg": "r4",
                "hook_1012_lr": "0x004981ab",
                "hook_1012_task_reg": "r10",
                "args_indices": {"out_wh": 5, "canvas": 6, "roi_wh": 7, "roi_xy": 8, "aux_wh": 9},
                "tail_target": "0x004b0a79",
                "status": "PROVEN",
            },
        },
        "hooks": hooks,
    }

    if write_files:
        check_output(map_path)
        map_path.parent.mkdir(parents=True, exist_ok=True)
        encoded = (json.dumps(result, indent=2) + "\n").encode()
        if not map_path.exists() or map_path.read_bytes() != encoded:
            write_output(map_path, encoded)
        print(f"[OK] Verified {map_path} ({len(hooks)} hooks, {len(diff_spans)} spans with zero overlap)")
    return live, result


def scan(write_files: bool = True, *, profile: str = DEFAULT_PROFILE,
         baseline_dir: Path | None = None, out_dir: Path | None = None) -> dict:
    return scan_input(write_files, profile, baseline_dir, out_dir)[1]


def main(profile: str = DEFAULT_PROFILE, baseline_dir: Path | None = None,
         out_dir: Path | None = None) -> int:
    scan(profile=profile, baseline_dir=baseline_dir, out_dir=out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(**cli_args(__doc__)))
