#!/usr/bin/env python3
"""Offline disassembly & binary layout proof for Sony A7C II 2.01 live av-cam.bin.

Verifies every address, branch, struct offset, slot layout, jump-table entry,
live register, and RX code cave range using Capstone against the live 2026-11-23
baseline binary, and writes aspect6/avcam/avcam_re_map.json.
Never modifies inputs and never imports USB/PMCA.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

AVCAM_DIR = Path(__file__).resolve().parent
WORKSPACE = AVCAM_DIR.parents[1]
sys.path.insert(0, str(WORKSPACE / "aspect6/config"))
from offline_paths import SPEC_PATH, load_spec, write_output  # noqa: E402

_input_paths = load_spec()["paths"]
LIVE_AVCAM = Path(_input_paths["live_baseline_dir"]) / "av-cam.bin"
OUT_JSON = AVCAM_DIR / "avcam_re_map.json"

BASE_VA = 0xFFFFFFC001000000
EXPECTED_SIZE = 13797088
EXPECTED_SHA256 = "90343f5f2edc0393ad8809d907cfe648dfd3a82ce0ef39cf06167929d8955096"
RX_START = 0x000C40
RX_END = 0x309200
LIRO_FORBIDDEN_START = 0x000000
LIRO_FORBIDDEN_END = 0x000C40
TEXT_REGIONS = {
    "r_w4":   {"start": 0x000D50, "end": 0x000D80, "fill": "zero"},
    "r_w5_c": {"start": 0x000EEC, "end": 0x000F00, "fill": "zero"},
    "r_w5_d": {"start": 0x000FAC, "end": 0x000FC0, "fill": "zero"},
    "r_w5_a": {"start": 0x0010A4, "end": 0x0010DC, "fill": "zero_or_nop"},
    "r_w5_b": {"start": 0x001294, "end": 0x0012C0, "fill": "zero"},
    "r_slot": {"start": 0x1F4570, "end": 0x1F4698, "fill": "set_slot_compaction"},
}


def disasm_range(md: Cs, data: bytes, start_off: int, end_off: int) -> list[dict]:
    out = []
    for ins in md.disasm(data[start_off:end_off], BASE_VA + start_off):
        foff = ins.address - BASE_VA
        out.append({
            "file_offset": hex(foff),
            "va": hex(ins.address),
            "bytes": ins.bytes.hex(),
            "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
            "text": f"{hex(foff)} ({hex(ins.address)}): {ins.mnemonic} {ins.op_str}".strip(),
        })
    return out


def find_insn(insns: list[dict], mnemonic: str, op_substr: str = "", off: int | None = None) -> dict | None:
    for item in insns:
        if off is not None and item["file_offset"] != hex(off):
            continue
        if item["mnemonic"] == mnemonic and op_substr in item["op_str"]:
            return item
    return None


def scan_region_and_patch_refs(
    data: bytes, regions: list[tuple[int, int]], watch_offs: set[int]
) -> tuple[list[dict], list[dict], list[dict]]:
    region_ptrs: list[dict] = []
    watch_ptrs: list[dict] = []
    watch_vas = {BASE_VA + x for x in watch_offs}
    va_ranges = [(BASE_VA + lo, BASE_VA + hi) for lo, hi in regions]

    for off in range(0, len(data) - 7, 4):
        q = struct.unpack_from("<Q", data, off)[0]
        if any(lo <= q < hi for lo, hi in va_ranges):
            region_ptrs.append({"offset": hex(off), "target_offset": hex(q - BASE_VA), "va": hex(q)})
        if q in watch_vas:
            watch_ptrs.append({"offset": hex(off), "target_offset": hex(q - BASE_VA), "va": hex(q)})

    def in_any_region(addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in regions)

    branch_hits: list[dict] = []
    for off in range(0, RX_END, 4):
        if in_any_region(off):
            continue
        w = struct.unpack_from("<I", data, off)[0]
        dst = None
        if (w & 0x7C000000) == 0x14000000:  # b / bl
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            dst = off + (imm << 2)
        elif (w & 0xFF000010) == 0x54000000:  # b.cond
            imm = (w >> 5) & 0x7FFFF
            if imm & 0x40000:
                imm -= 0x80000
            dst = off + (imm << 2)
        elif (w & 0x7E000000) == 0x34000000:  # cbz / cbnz
            imm = (w >> 5) & 0x7FFFF
            if imm & 0x40000:
                imm -= 0x80000
            dst = off + (imm << 2)
        elif (w & 0x7E000000) == 0x36000000:  # tbz / tbnz
            imm = (w >> 5) & 0x3FFF
            if imm & 0x2000:
                imm -= 0x4000
            dst = off + (imm << 2)
        elif (w & 0x9F000000) == 0x10000000:  # adr
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            dst = off + imm
        if dst is not None and (in_any_region(dst) or dst in watch_offs):
            branch_hits.append({"from_offset": hex(off), "target_offset": hex(dst)})

    return region_ptrs, watch_ptrs, branch_hits


def main() -> int:
    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    spec_avcam = spec["live_baseline_hashes"]["/system/av-cam.bin"]
    assert spec_avcam["size"] == EXPECTED_SIZE
    assert spec_avcam["sha256"] == EXPECTED_SHA256

    data = LIVE_AVCAM.read_bytes()
    actual_size = len(data)
    actual_sha = hashlib.sha256(data).hexdigest()
    assert actual_size == EXPECTED_SIZE, f"Size mismatch: {actual_size}"
    assert actual_sha == EXPECTED_SHA256, f"SHA-256 mismatch: {actual_sha}"

    # Verify RX region end and strict .text placement outside LIRO header/imports [0x000000, 0x000c40)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    rx_tail = disasm_range(md, data, 0x3091F4, 0x309200)
    assert find_insn(rx_tail, "ret", "", off=0x3091FC) is not None
    first_rodata_ptr = struct.unpack_from("<Q", data, RX_END)[0]
    assert first_rodata_ptr == BASE_VA + 0x30798

    # Verify LIRO import table pointer *(base + 0x20) + 0x48 == base + 0x1ec (liro.ko boot overwrite)
    liro_ptr = struct.unpack_from("<Q", data, 0x20)[0]
    assert liro_ptr == BASE_VA + 0x1A4

    for name, reg in TEXT_REGIONS.items():
        s, e, fill = reg["start"], reg["end"], reg["fill"]
        assert RX_START <= s < e <= RX_END, f"{name} outside .text [0x{RX_START:x}, 0x{RX_END:x})"
        chunk = data[s:e]
        if fill == "zero":
            assert not any(chunk), f"{name} [0x{s:x}, 0x{e:x}) is not all-zero"
        elif fill == "zero_or_nop":
            nop = b"\x1f\x20\x03\xd5"
            for p in range(0, len(chunk), 4):
                w = chunk[p : p + 4]
                assert w == b"\x00\x00\x00\x00" or w == nop, f"{name} non-pad word at 0x{s+p:x}"

    regions_list = [(r["start"], r["end"]) for r in TEXT_REGIONS.values()]
    watch_offs = {
        0x1F38A8, 0x1F38AC,
        0x1F38CC, 0x1F38D0,
        0x205E60, 0x205E68, 0x205E6C,
        0x206000, 0x206004,
    }
    region_ptrs, watch_ptrs, branch_hits = scan_region_and_patch_refs(data, regions_list, watch_offs)
    assert region_ptrs == [], f"Unexpected pointers into text regions: {region_ptrs}"
    assert branch_hits == [{"from_offset": "0x20246c", "target_offset": "0x1f4570"}], (
        f"Unexpected branches into text regions/patch/resume: {branch_hits}"
    )
    assert watch_ptrs == [
        {"offset": "0x377b38", "target_offset": "0x205e60", "va": hex(BASE_VA + 0x205E60)}
    ], f"Unexpected watch pointers: {watch_ptrs}"

    # --- 1. Prove pkt_to_formats (0x1f3844..0x1f3918) & Windows 1 and 2 ---
    pkt_insns = disasm_range(md, data, 0x1F3844, 0x1F391C)
    assert find_insn(pkt_insns, "mov", "x20, x1", off=0x1F384C) is not None
    assert find_insn(pkt_insns, "mov", "x19, x0", off=0x1F3850) is not None
    assert find_insn(pkt_insns, "add", "x21, x20, #0x1e8", off=0x1F3858) is not None

    # Window 1 setup & bl format_ctor
    assert find_insn(pkt_insns, "ldr", "w1, [x20, #0x1b0]", off=0x1F3888) is not None
    assert find_insn(pkt_insns, "ldr", "w3, [x20]", off=0x1F3890) is not None
    assert find_insn(pkt_insns, "add", "x7, x19, #0xa4", off=0x1F3898) is not None
    assert find_insn(pkt_insns, "mov", "x0, x19", off=0x1F389C) is not None
    w1_insn = find_insn(pkt_insns, "bl", hex(BASE_VA + 0x1F391C), off=0x1F38A8)
    assert w1_insn is not None and w1_insn["bytes"] == "1d000094"

    # Immediately after Window 1: x0 is NOT read/checked; x1, x0 are reloaded for Window 2
    assert find_insn(pkt_insns, "ldr", "w1, [x20, #0x1bc]", off=0x1F38AC) is not None
    assert find_insn(pkt_insns, "ldr", "w3, [x20]", off=0x1F38B4) is not None
    assert find_insn(pkt_insns, "add", "x7, x19, #0x204", off=0x1F38BC) is not None
    assert find_insn(pkt_insns, "mov", "x0, x19", off=0x1F38C0) is not None
    assert find_insn(pkt_insns, "mov", "x6, x21", off=0x1F38C8) is not None
    w2_insn = find_insn(pkt_insns, "bl", hex(BASE_VA + 0x1F391C), off=0x1F38CC)
    assert w2_insn is not None and w2_insn["bytes"] == "14000094"

    # Immediately after Window 2: x0 is NOT read/checked; Main/Sub W,H loaded and x0 reloaded at 0x1f38f0
    assert find_insn(pkt_insns, "ldrh", "w8, [x20, #0x1b8]", off=0x1F38D0) is not None
    assert find_insn(pkt_insns, "ldrh", "w9, [x20, #0x1b6]", off=0x1F38D4) is not None
    assert find_insn(pkt_insns, "strh", "w8, [x19, #0x366]", off=0x1F38D8) is not None
    assert find_insn(pkt_insns, "strh", "w9, [x19, #0x364]", off=0x1F38DC) is not None
    assert find_insn(pkt_insns, "ldrh", "w8, [x20, #0x1c4]", off=0x1F38E0) is not None
    assert find_insn(pkt_insns, "ldrh", "w9, [x20, #0x1c2]", off=0x1F38E4) is not None
    assert find_insn(pkt_insns, "strh", "w8, [x19, #0x36a]", off=0x1F38E8) is not None
    assert find_insn(pkt_insns, "strh", "w9, [x19, #0x368]", off=0x1F38EC) is not None
    assert find_insn(pkt_insns, "mov", "x0, x19", off=0x1F38F0) is not None

    # --- 2. Prove format_ctor (0x1f391c) and set_slot_dims (0x1f45b0) + DMM region ---
    fmt_ctor_insns = disasm_range(md, data, 0x1F391C, 0x1F3BA8)
    assert find_insn(fmt_ctor_insns, "str", "w1, [x19]", off=0x1F3938) is not None
    assert find_insn(fmt_ctor_insns, "add", "x1, x20, #0x12c", off=0x1F3A00) is not None
    assert find_insn(fmt_ctor_insns, "add", "x0, x19, #0x10", off=0x1F3A04) is not None
    assert find_insn(fmt_ctor_insns, "mov", "w2, #0x90", off=0x1F3A08) is not None
    assert find_insn(fmt_ctor_insns, "bl", hex(BASE_VA + 0xD80), off=0x1F3A0C) is not None
    # DMM buffer descriptors written at slot+0xa0..0xcc
    for dmm_off in (0xA0, 0xA4, 0xA8, 0xAC, 0xB0, 0xB4, 0xB8, 0xBC, 0xC0, 0xC4, 0xC8, 0xCC):
        assert find_insn(fmt_ctor_insns, "str", f"w8, [x19, #{hex(dmm_off)}]") is not None

    # Native DMM descriptor accessor 0x1f4320 confirms Main slot+0xa0 = x0+0x144, Sub slot+0xa0 = x0+0x2a4
    dmm_helper_insns = disasm_range(md, data, 0x1F4320, 0x1F435C)
    assert find_insn(dmm_helper_insns, "add", "x1, x0, #0x144", off=0x1F433C) is not None
    assert find_insn(dmm_helper_insns, "add", "x1, x0, #0x2a4", off=0x1F4350) is not None

    set_slot_insns = disasm_range(md, data, 0x1F45B0, 0x1F4674)
    assert find_insn(set_slot_insns, "cmp", "w20, #0x10", off=0x1F45C8) is not None
    assert find_insn(set_slot_insns, "cmp", "w20, #1", off=0x1F45D0) is not None
    assert find_insn(set_slot_insns, "add", "x22, x0, #0xa4", off=0x1F45D8) is not None
    assert find_insn(set_slot_insns, "add", "x22, x0, #0x204", off=0x1F45E0) is not None
    # Bitmask check for formats {1=JPEG, 2=RAW, 4=HEIF} -> 0x16 = (1<<1)|(1<<2)|(1<<4)
    assert find_insn(set_slot_insns, "mov", "w10, #0x16", off=0x1F45EC) is not None
    # Geometry fields inside slot+0x10..0x9f written by set_slot_dims
    assert find_insn(set_slot_insns, "str", "w21, [x22, #0x20]", off=0x1F4604) is not None
    assert find_insn(set_slot_insns, "stp", "w19, wzr, [x22, #0x2c]", off=0x1F460C) is not None
    assert find_insn(set_slot_insns, "bl", hex(BASE_VA + 0x1F2F2C), off=0x1F461C) is not None
    assert find_insn(set_slot_insns, "str", "w21, [x22, #0x10]", off=0x1F462C) is not None
    assert find_insn(set_slot_insns, "str", "w19, [x22, #0x1c]", off=0x1F4630) is not None
    assert find_insn(set_slot_insns, "str", "w21, [x22, #0x50]", off=0x1F4634) is not None
    assert find_insn(set_slot_insns, "str", "w19, [x22, #0x9c]", off=0x1F4640) is not None
    # Sub slot adjustment +0xb69c / +0xb758
    assert find_insn(set_slot_insns, "mov", "w9, #0xb69c", off=0x1F464C) is not None
    assert find_insn(set_slot_insns, "mov", "w10, #0xb758", off=0x1F4650) is not None

    helper_2f2c_insns = disasm_range(md, data, 0x1F2F2C, 0x1F2F38)
    assert find_insn(helper_2f2c_insns, "str", "w1, [x0, #0x30]", off=0x1F2F2C) is not None
    assert find_insn(helper_2f2c_insns, "str", "w2, [x0, #0x3c]", off=0x1F2F30) is not None

    # Confirm set_slot_dims never touches slot+0xa0..0xcc
    for ins in set_slot_insns:
        for dmm_off in range(0xA0, 0xD0, 4):
            assert f"#{hex(dmm_off)}]" not in ins["op_str"], f"Unexpected DMM write in set_slot_dims: {ins}"

    # --- 3. Prove Window 4 (0x205e60..0x205e74) & get_scn_size (0x208128) ---
    w4_head_insns = disasm_range(md, data, 0x205B24, 0x205C68)
    assert find_insn(w4_head_insns, "mov", "x22, x2", off=0x205B44) is not None
    assert find_insn(w4_head_insns, "mov", "x26, x6", off=0x205B48) is not None
    assert find_insn(w4_head_insns, "mov", "x27, x4", off=0x205B50) is not None
    assert find_insn(w4_head_insns, "mov", "x0, x27", off=0x205BD4) is not None
    assert find_insn(w4_head_insns, "bl", hex(BASE_VA + 0xD80), off=0x205BD8) is not None
    assert find_insn(w4_head_insns, "ldrh", "w8, [sp, #0xd8]", off=0x205C3C) is not None
    assert find_insn(w4_head_insns, "ldrh", "w9, [sp, #0xda]", off=0x205C4C) is not None

    w4_insns = disasm_range(md, data, 0x205E60, 0x205E7C)
    assert find_insn(w4_insns, "ldr", "w0, [x22, #0x80]", off=0x205E60) is not None
    assert find_insn(w4_insns, "add", "x1, sp, #0xd8", off=0x205E64) is not None
    w4_patch = find_insn(w4_insns, "bl", hex(BASE_VA + 0x208128), off=0x205E68)
    assert w4_patch is not None and w4_patch["bytes"] == "b0080094"
    assert find_insn(w4_insns, "b", hex(BASE_VA + 0x205C3C), off=0x205E6C) is not None

    jt_377b30 = [struct.unpack_from("<Q", data, 0x377B30 + i * 8)[0] - BASE_VA for i in range(4)]
    assert jt_377b30 == [0x205C2C, 0x205E60, 0x205E70, 0x205C2C]

    get_scn_insns = disasm_range(md, data, 0x208128, 0x208148)
    assert find_insn(get_scn_insns, "strh", "w9, [x1, #2]", off=0x20813C) is not None
    assert find_insn(get_scn_insns, "strh", "w8, [x1]", off=0x208140) is not None
    assert find_insn(get_scn_insns, "ret", "", off=0x208144) is not None

    # --- 4. Prove Window 5 (0x205ecc..0x206060) & get_thm_size (0x208148) ---
    w5_full_insns = disasm_range(md, data, 0x205ECC, 0x206060)
    assert find_insn(w5_full_insns, "mov", "x20, x1", off=0x205EEC) is not None
    assert find_insn(w5_full_insns, "mov", "x23, x2", off=0x205EF0) is not None
    assert find_insn(w5_full_insns, "mov", "x19, x4", off=0x205EF8) is not None
    assert find_insn(w5_full_insns, "ldr", "w29, [x20, #0x98]", off=0x205EFC) is not None
    assert find_insn(w5_full_insns, "mov", "w21, #1", off=0x205F04) is not None
    assert find_insn(w5_full_insns, "ldrh", "w8, [x23, #4]", off=0x205F8C) is not None
    assert find_insn(w5_full_insns, "ldrh", "w9, [x23, #6]", off=0x205F94) is not None
    assert find_insn(w5_full_insns, "ldrh", "w8, [x19, #4]", off=0x205FCC) is not None
    assert find_insn(w5_full_insns, "ldrh", "w9, [x19, #6]", off=0x205FD4) is not None
    assert find_insn(w5_full_insns, "ldr", "w0, [x20, #0x80]", off=0x205FF8) is not None
    assert find_insn(w5_full_insns, "add", "x1, sp, #0x18", off=0x205FFC) is not None
    w5_patch = find_insn(w5_full_insns, "bl", hex(BASE_VA + 0x208148), off=0x206000)
    assert w5_patch is not None and w5_patch["bytes"] == "52080094"

    # Native centering + fill + flags immediately following 0x206000
    assert find_insn(w5_full_insns, "ldrh", "w8, [sp, #0x18]", off=0x206004) is not None
    assert find_insn(w5_full_insns, "ldrh", "w9, [sp, #0x1a]", off=0x206008) is not None
    assert find_insn(w5_full_insns, "strh", "w8, [sp, #0x148]", off=0x20600C) is not None
    assert find_insn(w5_full_insns, "strh", "w9, [sp, #0x14a]", off=0x206010) is not None
    assert find_insn(w5_full_insns, "sub", "w8, w21, w8", off=0x206018) is not None
    assert find_insn(w5_full_insns, "and", "w8, w8, #0xfffe", off=0x20602C) is not None
    assert find_insn(w5_full_insns, "strh", "w8, [sp, #0x144]", off=0x206030) is not None
    assert find_insn(w5_full_insns, "mov", "w10, #0x8000000", off=0x206038) is not None
    assert find_insn(w5_full_insns, "mov", "w11, #0x800", off=0x20603C) is not None
    assert find_insn(w5_full_insns, "str", "w10, [sp, #0x58]", off=0x206054) is not None
    assert find_insn(w5_full_insns, "strh", "w8, [sp, #0x146]", off=0x206058) is not None
    assert find_insn(w5_full_insns, "strh", "w11, [sp, #0x5c]", off=0x20605C) is not None

    get_thm_insns = disasm_range(md, data, 0x208148, 0x208168)
    assert find_insn(get_thm_insns, "strh", "w9, [x1, #2]", off=0x20815C) is not None
    assert find_insn(get_thm_insns, "strh", "w8, [x1]", off=0x208160) is not None
    assert find_insn(get_thm_insns, "ret", "", off=0x208164) is not None

    scn_tbl = [list(struct.unpack_from("<HH", data, 0x3F146E + i * 4)) for i in range(6)]
    thm_tbl = [list(struct.unpack_from("<HH", data, 0x3F1486 + i * 4)) for i in range(6)]

    report = {
        "schema": "a7c2_avcam_re_map_v1",
        "target_binary": {
            "path": LIVE_AVCAM.name,
            "size": actual_size,
            "sha256": actual_sha,
            "base_va": hex(BASE_VA),
            "rx_end_offset": hex(RX_END),
            "rx_end_va": hex(BASE_VA + RX_END),
        },
        "text_regions": {
            "status": "PROVEN",
            "rx_start_offset": hex(RX_START),
            "rx_end_offset": hex(RX_END),
            "liro_forbidden_range": f"{hex(LIRO_FORBIDDEN_START)}..{hex(LIRO_FORBIDDEN_END)}",
            "regions": {
                k: {"file_start": hex(v["start"]), "file_end": hex(v["end"]),
                    "va_start": hex(BASE_VA + v["start"]), "va_end": hex(BASE_VA + v["end"]),
                    "bytes": v["end"] - v["start"], "fill": v["fill"]}
                for k, v in TEXT_REGIONS.items()
            },
            "incoming_pointers": region_ptrs,
            "incoming_branches": branch_hits,
        },
        "pkt_to_formats": {
            "status": "PROVEN",
            "func_offset": "0x1f3844",
            "func_va": hex(BASE_VA + 0x1F3844),
            "func_end_offset": "0x1f3918",
            "format_ctor_offset": "0x1f391c",
            "format_ctor_va": hex(BASE_VA + 0x1F391C),
            "x0_checked_after_w1": False,
            "x0_checked_after_w2": False,
            "x0_checked_note": (
                "0x1f38ac reloads w1 from [x20, #0x1bc] and 0x1f38c0 overwrites x0 with x19; "
                "0x1f38d0 loads [x20, #0x1b8] and 0x1f38f0 overwrites x0 with x19. "
                "Neither call site checks x0 returned by format_ctor (which returns memcpy dst=slot+0x10 for JPEG). "
                "Hooks still preserve x0 across checks and set_slot_dims for strict ABI hygiene."
            ),
            "window_1_main_ctor": {
                "status": "PROVEN",
                "patch_offset": "0x1f38a8",
                "patch_va": hex(BASE_VA + 0x1F38A8),
                "resume_va": hex(BASE_VA + 0x1F38AC),
                "orig_bytes_hex": w1_insn["bytes"],
                "orig_insn": w1_insn["text"],
                "slot_base": "x19 + 0xa4",
                "set_slot_dims_w1": 1,
                "pkt_aspect_offset": "x20 + 0x0",
                "pkt_width_offset": "x20 + 0x1b6 (ldrh)",
                "pkt_height_offset": "x20 + 0x1b8 (ldrh)",
                "slot_format_offset": "x19 + 0xa4 (slot + 0x0)",
                "slot_cur_width_offset": "x19 + 0xc4 (slot + 0x20)",
                "slot_cur_height_offset": "x19 + 0xd0 (slot + 0x2c)",
            },
            "window_2_sub_ctor": {
                "status": "PROVEN",
                "patch_offset": "0x1f38cc",
                "patch_va": hex(BASE_VA + 0x1F38CC),
                "resume_va": hex(BASE_VA + 0x1F38D0),
                "orig_bytes_hex": w2_insn["bytes"],
                "orig_insn": w2_insn["text"],
                "slot_base": "x19 + 0x204",
                "set_slot_dims_w1": 16,
                "pkt_aspect_offset": "x20 + 0x0",
                "pkt_width_offset": "x20 + 0x1c2 (ldrh)",
                "pkt_height_offset": "x20 + 0x1c4 (ldrh)",
                "slot_format_offset": "x19 + 0x204 (slot + 0x0)",
                "slot_cur_width_offset": "x19 + 0x224 (slot + 0x20)",
                "slot_cur_height_offset": "x19 + 0x230 (slot + 0x2c)",
            },
            "evidence_disasm": [i["text"] for i in pkt_insns],
        },
        "set_slot_dims_and_slot_layout": {
            "status": "PROVEN",
            "set_slot_dims_offset": "0x1f45b0",
            "set_slot_dims_va": hex(BASE_VA + 0x1F45B0),
            "helper_write_40_4c_offset": "0x1f2f2c",
            "dmm_helper_offset": "0x1f4320",
            "slot_stride_bytes": "0x160",
            "main_slot_offset_in_stillinfo": "0xa4",
            "sub_slot_offset_in_stillinfo": "0x204",
            "geometry_region_in_slot": "slot + 0x10 .. 0x9f (0x90 B)",
            "dmm_descriptor_region_in_slot": "slot + 0xa0 .. 0xcc (0x30 B; Main=x19+0x144..0x170, Sub=x19+0x2a4..0x2d0)",
            "set_slot_dims_writes_dmm_region": False,
            "sub_slot_extra_offsets": {
                "slot+0x14": "+= 0xb69c when w1 == 0x10",
                "slot+0x54": "= (old slot+0x14) + 0xb758 when w1 == 0x10",
            },
            "evidence_disasm": [i["text"] for i in set_slot_insns],
        },
        "window_4_scn": {
            "status": "PROVEN",
            "jump_table_entry_offset": "0x377b38",
            "jump_table_target_offset": "0x205e60",
            "jump_table_target_va": hex(BASE_VA + 0x205E60),
            "jump_table_target_untouched": True,
            "patch_offset": "0x205e68",
            "patch_va": hex(BASE_VA + 0x205E68),
            "resume_va": hex(BASE_VA + 0x205E6C),
            "orig_bytes_hex": w4_patch["bytes"],
            "orig_insn": w4_patch["text"],
            "get_scn_size_offset": "0x208128",
            "get_scn_size_va": hex(BASE_VA + 0x208128),
            "src_geom_12B_reg": "x27",
            "src_geom_width_offset": "x27 + 0x4 (ldrh)",
            "src_geom_height_offset": "x27 + 0x6 (ldrh)",
            "out_ptr_reg": "x1 (= sp + 0xd8)",
            "native_scn_table_0x3f146e": scn_tbl,
            "evidence_disasm": [i["text"] for i in w4_insns],
        },
        "window_5_thm": {
            "status": "PROVEN",
            "func_offset": "0x205ecc",
            "func_va": hex(BASE_VA + 0x205ECC),
            "patch_offset": "0x206000",
            "patch_va": hex(BASE_VA + 0x206000),
            "resume_va": hex(BASE_VA + 0x206004),
            "orig_bytes_hex": w5_patch["bytes"],
            "orig_insn": w5_patch["text"],
            "get_thm_size_offset": "0x208148",
            "get_thm_size_va": hex(BASE_VA + 0x208148),
            "src_geom_12B_reg": "x23 (loaded from x2 at 0x205ef0)",
            "dst_canvas_12B_reg": "x19 (loaded from x4 at 0x205ef8; 160x120)",
            "ctx_reg": "x20 (loaded from x1 at 0x205eec; aspect at [x20, #0x80])",
            "live_regs_across_0x206000": {
                "w21": "1 (set at 0x205f04, consumed at 0x206018 sub w8, w21, w8)",
                "w29": "[x20, #0x98] (loaded at 0x205efc, stored at 0x206168)",
                "x19_x28": "callee-saved state across resize stage",
            },
            "native_centering_tail": "0x206004..0x20605c (x_off even, y_off, fill=0x08000000 at sp+0x58, flags=0x0800 at sp+0x5c)",
            "native_thm_table_0x3f1486": thm_tbl,
            "evidence_disasm": [i["text"] for i in disasm_range(md, data, 0x205EF0, 0x206060)],
        },
    }

    write_output(OUT_JSON, json.dumps(report, indent=2) + "\n")
    print(
        f"[OK] Wrote {OUT_JSON} (text_regions=PROVEN, "
        f"W1={report['pkt_to_formats']['window_1_main_ctor']['status']}, "
        f"W2={report['pkt_to_formats']['window_2_sub_ctor']['status']}, "
        f"W4={report['window_4_scn']['status']}, "
        f"W5={report['window_5_thm']['status']})"
    )
    return 0


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    raise SystemExit(main())
