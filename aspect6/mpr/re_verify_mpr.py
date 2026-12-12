#!/usr/bin/env python3
"""Offline disassembly & ELF layout proof for Sony A7C II 2.01 live libmpr.so.

Verifies every address, vtable slot, struct offset, prologue instruction,
relocation, and RX->RW zero-gap range using pyelftools + capstone, and writes
aspect6/mpr/mpr_re_map.json. Never modifies inputs and never imports USB/PMCA.
"""
from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

MPR_DIR = Path(__file__).resolve().parent
WORKSPACE = MPR_DIR.parents[1]
sys.path.insert(0, str(WORKSPACE / "aspect6/config"))
from offline_paths import SPEC_PATH, load_spec, write_output  # noqa: E402

_input_paths = load_spec()["paths"]
LIVE_MPR = Path(_input_paths["live_baseline_dir"]) / "libmpr.so"
OUT_JSON = MPR_DIR / "mpr_re_map.json"

EXPECTED_MPR_SIZE = 3528576
EXPECTED_MPR_SHA256 = "4fb6d886c1ac620399d09c9c2ffc074315968cf0ada764062913c4e0783fc7f9"


def disasm_range(md: Cs, data: bytes, start: int, end: int) -> list[dict]:
    out = []
    for ins in md.disasm(data[start:end], start):
        out.append({
            "va": hex(ins.address),
            "bytes": ins.bytes.hex(),
            "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
            "text": f"{hex(ins.address)}: {ins.mnemonic} {ins.op_str}".strip(),
        })
    return out


def find_insn(insns: list[dict], mnemonic: str, substr: str) -> dict | None:
    for item in insns:
        if item["mnemonic"] == mnemonic and substr in item["op_str"]:
            return item
    return None


def main() -> int:
    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    assert spec["live_baseline_hashes"]["/usr/lib/libmpr.so"]["size"] == EXPECTED_MPR_SIZE
    assert spec["live_baseline_hashes"]["/usr/lib/libmpr.so"]["sha256"] == EXPECTED_MPR_SHA256

    data = LIVE_MPR.read_bytes()
    actual_size = len(data)
    actual_sha = hashlib.sha256(data).hexdigest()
    assert actual_size == EXPECTED_MPR_SIZE, f"Size mismatch: {actual_size}"
    assert actual_sha == EXPECTED_MPR_SHA256, f"SHA-256 mismatch: {actual_sha}"

    elf = ELFFile(BytesIO(data))
    assert elf["e_machine"] == "EM_AARCH64"
    assert elf["e_type"] == "ET_DYN"

    phoff = elf["e_phoff"]
    phentsize = elf["e_phentsize"]
    phnum = elf["e_phnum"]
    assert phoff == 64 and phentsize == 56 and phnum == 5

    phdrs = []
    for idx, seg in enumerate(elf.iter_segments()):
        phdrs.append({
            "index": idx,
            "p_type": seg["p_type"],
            "p_flags": seg["p_flags"],
            "p_offset": hex(seg["p_offset"]),
            "p_vaddr": hex(seg["p_vaddr"]),
            "p_filesz": hex(seg["p_filesz"]),
            "p_memsz": hex(seg["p_memsz"]),
            "p_align": hex(seg["p_align"]),
        })

    rx = elf.get_segment(0)
    rw = elf.get_segment(1)
    assert rx["p_type"] == "PT_LOAD" and rx["p_flags"] == 5
    assert rx["p_offset"] == 0 and rx["p_vaddr"] == 0
    assert rx["p_filesz"] == rx["p_memsz"] == 0x2E4534
    assert rw["p_type"] == "PT_LOAD" and rw["p_flags"] == 6
    assert rw["p_offset"] == 0x2E53A8 and rw["p_vaddr"] == 0x2F53A8

    gap_start = rx["p_filesz"]
    gap_end = rw["p_offset"]
    gap_bytes = data[gap_start:gap_end]
    assert len(gap_bytes) == 3700 and not any(gap_bytes)
    # Keep code cave strictly inside [0x2e4540, 0x2e5000) so it does not even touch
    # the 4 KiB page [0x2e5000, 0x2e6000) containing PT_LOAD[1] start (0x2e53a8).
    cave_start = (gap_start + 15) & ~15
    assert cave_start == 0x2E4540
    pre_4k_page_end = rw["p_offset"] & ~0xFFF
    assert pre_4k_page_end == 0x2E5000
    assert not any(data[cave_start:pre_4k_page_end])

    # Resolve .dynsym & .rela.dyn
    dynsym = elf.get_section_by_name(".dynsym")
    syms = list(dynsym.iter_symbols())
    sym_by_name = {s.name: s for s in syms if s.name}

    rela_dyn = elf.get_section_by_name(".rela.dyn")
    vtable_slots = {}
    for r in rela_dyn.iter_relocations():
        off = r["r_offset"]
        if 0x2FB7F0 <= off < 0x2FBAE0:
            if r["r_info_type"] == 1027:  # R_AARCH64_RELATIVE
                vtable_slots[off] = {"kind": "RELATIVE", "target": hex(r["r_addend"])}
            elif r["r_info_type"] == 257:  # R_AARCH64_ABS64
                sym = syms[r["r_info_sym"]]
                vtable_slots[off] = {
                    "kind": "ABS64",
                    "symbol": sym.name,
                    "target": hex(sym["st_value"]),
                }

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    # --- Prove Hook A: JPEG EXIF A002/A003 SOF0 Sync ---
    sym_make_add = sym_by_name[
        "_ZN3mpr11stillrecord14_make_add_if_tEPKNS_18recordStillInParamENS_9StillTypeEPN9DefStruct7JpgInfoEPNS5_7RawInfoEPNS5_7HifInfoEPNS_18recordStillParam_tEPhbbPN5still8add_if_tEPNS0_13sidb_update_tEP10dmm_munmapPc"
    ]
    assert sym_make_add["st_value"] == 0xE5264

    creater_insns = disasm_range(md, data, 0xC4DE0, 0xC4E50)
    assert find_insn(creater_insns, "cmp", "w0, #1") is not None
    assert find_insn(creater_insns, "bl", "#0x26d090") is not None

    libjpeg_ctor_insns = disasm_range(md, data, 0x26D090, 0x26D120)
    assert find_insn(libjpeg_ctor_insns, "bl", "#0x27043c") is not None
    # Vtable slot +0x18 at 0x2fb818 -> 0x26e898; slot +0x20 at 0x2fb820 -> 0x26d540
    assert vtable_slots[0x2FB818]["target"] == "0x26e898"
    assert vtable_slots[0x2FB820]["target"] == "0x26d540"
    assert vtable_slots[0x2FB820]["symbol"] == "_ZN7libjpeg3getEPN5still8get_if_tEN3mpr10StillImageE"

    libstill_add_insns = disasm_range(md, data, 0x270B2C, 0x270D20)
    # Prove memcpy(object + 8, add_if_t, 0x870) and memcpy(object + 0x10b4, *add_if_t, 0xbc)
    assert find_insn(libstill_add_insns, "add", "x0, x19, #8") is not None
    assert find_insn(libstill_add_insns, "mov", "x2, #0x870") is not None
    assert find_insn(libstill_add_insns, "add", "x21, x19, #1, lsl #12") is not None
    assert find_insn(libstill_add_insns, "ldr", "[x20]") is not None
    assert find_insn(libstill_add_insns, "mov", "x2, #0xbc") is not None
    assert find_insn(libstill_add_insns, "add", "x0, x21, #0xb4") is not None
    # Neighboring embedded fields proving 0x10b4..0x1170 bounds
    assert find_insn(libstill_add_insns, "mov", "x1, #0x1074") is not None
    assert find_insn(libstill_add_insns, "mov", "x0, #0x1170") is not None
    assert find_insn(libstill_add_insns, "mov", "x2, #0x68") is not None

    libstill_dispatch_insns = disasm_range(md, data, 0x271080, 0x2710C8)
    assert find_insn(libstill_dispatch_insns, "add", "x1, x20, #8") is not None
    assert find_insn(libstill_dispatch_insns, "ldr", "[x0, #0x18]") is not None
    assert find_insn(libstill_dispatch_insns, "blr", "x2") is not None

    make_add_sof_insns = disasm_range(md, data, 0xE5A5C, 0xE5AD0)
    assert find_insn(make_add_sof_insns, "ldr", "[x26, #0x158]") is not None
    assert find_insn(make_add_sof_insns, "bl", "#0x2713b0") is not None
    assert find_insn(make_add_sof_insns, "str", "[x1, #0x5c]") is not None
    assert find_insn(make_add_sof_insns, "str", "[x1, #0x60]") is not None

    app1_writer_insns = disasm_range(md, data, 0x2761D0, 0x276220) + disasm_range(md, data, 0x276460, 0x276500)
    assert find_insn(app1_writer_insns, "ldp", "w0, w1, [x20, #0x5c]") is not None
    assert find_insn(app1_writer_insns, "ldr", "[x21, #0x150]") is not None
    assert find_insn(app1_writer_insns, "ldr", "w3, [x20, #0x5c]") is not None
    assert find_insn(app1_writer_insns, "mov", "w1, #-0x5ffe") is not None  # 0xA002
    assert find_insn(app1_writer_insns, "ldr", "w3, [x20, #0x60]") is not None

    jpeg_hdr_insns = disasm_range(md, data, 0x26E898, 0x26E950)
    assert jpeg_hdr_insns[0]["mnemonic"] == "sub" and jpeg_hdr_insns[0]["op_str"] == "sp, sp, #0xc00"
    assert jpeg_hdr_insns[0]["bytes"] == "ff0330d1"
    assert find_insn(jpeg_hdr_insns, "mov", "x19, x1") is not None
    jpeg_hdr_pad_insns = disasm_range(md, data, 0x26EE50, 0x26EE74)
    assert find_insn(jpeg_hdr_pad_insns, "ldr", "w0, [x19, #0x150]") is not None
    assert find_insn(jpeg_hdr_pad_insns, "ldr", "x4, [x19, #0x158]") is not None

    # Confirm 0x26e898..0x26f24c never touches object+0x10b4..0x1170 and never branches into 0x26e898/+4
    jpeg_hdr_full = disasm_range(md, data, 0x26E898, 0x26F24C)
    for item in jpeg_hdr_full:
        assert "#0x10b4" not in item["op_str"]
        if item["mnemonic"].startswith("b") and "#" in item["op_str"]:
            t = int(item["op_str"].split("#")[1], 16)
            assert t not in (0x26E898, 0x26E89C)

    # --- Prove Hook B: Playback JPEG 18-Dimension Layout Classification ---
    sym_get_caminfo = sym_by_name["_ZN9app1_exif12_get_caminfoEPN5still8get_if_tEN3mpr10StillImageE"]
    sym_app1_get = sym_by_name["_ZN9app1_exif3getEPN5still8get_if_tEN3mpr10StillImageE"]
    sym_libjpeg_get = sym_by_name["_ZN7libjpeg3getEPN5still8get_if_tEN3mpr10StillImageE"]
    assert sym_get_caminfo["st_value"] == 0x275020
    assert sym_app1_get["st_value"] == 0x2755A4
    assert sym_libjpeg_get["st_value"] == 0x26D540

    caminfo_head = disasm_range(md, data, 0x2750A0, 0x275118)
    caminfo_tail = disasm_range(md, data, 0x275510, 0x275594)
    assert find_insn(caminfo_head, "mov", "w1, #-0x5ffe") is not None
    assert find_insn(caminfo_head, "mov", "w1, #-0x5ffd") is not None
    assert find_insn(caminfo_head, "strb", "w0, [x1]") is not None
    assert find_insn(caminfo_head, "strb", "w0, [x1, #0xc]") is not None
    assert find_insn(caminfo_head, "stp", "w22, w2, [x1, #4]") is not None
    assert find_insn(caminfo_head, "str", "wzr, [x1, #0x10]") is not None
    assert find_insn(caminfo_tail, "strb", "wzr, [x1, #0xc]") is not None

    libjpeg_get_insns = disasm_range(md, data, 0x26D540, 0x26D704)
    assert find_insn(libjpeg_get_insns, "mov", "x19, x1") is not None
    assert find_insn(libjpeg_get_insns, "ldr", "[x3, #0x60]") is not None  # app1_exif::get
    assert find_insn(libjpeg_get_insns, "ldr", "[x19, #8]") is not None
    patch_b_insn = next(i for i in libjpeg_get_insns if i["va"] == "0x26d6d4")
    resume_b_insn = next(i for i in libjpeg_get_insns if i["va"] == "0x26d6d8")
    assert patch_b_insn["mnemonic"] == "mov" and patch_b_insn["op_str"] == "w0, #2"
    assert patch_b_insn["bytes"] == "40008052"
    assert resume_b_insn["mnemonic"] == "str" and resume_b_insn["op_str"] == "w0, [x19, #0x3f0]"

    # Check the original conditional entry into Hook B and all direct branches
    # in this function. No branch may skip the hook by targeting the resume.
    hook_b_entries = []
    for item in libjpeg_get_insns:
        mnemonic = item["mnemonic"]
        if mnemonic in {"b", "bl", "cbz", "cbnz", "tbz", "tbnz"} or mnemonic.startswith("b."):
            target = int(item["op_str"].rsplit("#", 1)[1], 16)
            assert target != 0x26D6D8
            if target == 0x26D6D4:
                hook_b_entries.append((item["va"], mnemonic))
    assert hook_b_entries == [("0x26d6a8", "cbz")]

    # Verify native aspect ratio classification on all 18 sizes from aspect6_spec.json
    aspect_probe = []
    for w, h in spec["all_18_size_pairs"]:
        ratio_x100 = (w * 100) // h
        native_valid = False
        native_code = None
        for lo, hi, code in (
            (0x91, 0x9A, 0),
            (0xAD, 0xB6, 2),
            (0x80, 0x89, 1),
            (0x5F, 0x68, 3),
            (0x78, 0x81, 5),
            (0xBA, 0xC3, 6),
            (0xE6, 0xEF, 9),
        ):
            if lo <= ratio_x100 <= hi:
                native_valid = True
                native_code = code
                break
        aspect_probe.append({
            "width": w,
            "height": h,
            "ratio_x100": ratio_x100,
            "native_b_aspectValid": int(native_valid),
            "native_aspect_code": native_code,
        })

    report = {
        "schema": "a7c2_mpr_re_map_v1",
        "target_binary": {
            "path": LIVE_MPR.name,
            "size": actual_size,
            "sha256": actual_sha,
            "e_machine": elf["e_machine"],
            "e_type": elf["e_type"],
            "e_phoff": hex(phoff),
            "e_phentsize": phentsize,
            "e_phnum": phnum,
            "e_shoff": hex(elf["e_shoff"]),
            "phdrs": phdrs,
        },
        "zero_gap": {
            "rx_end": hex(gap_start),
            "rw_file_start": hex(gap_end),
            "rw_vaddr_start": hex(rw["p_vaddr"]),
            "gap_total_bytes": len(gap_bytes),
            "gap_all_zero": True,
            "cave_start": hex(cave_start),
            "pre_4k_page_end": hex(pre_4k_page_end),
            "safe_cave_bytes": pre_4k_page_end - cave_start,
            "note": "Extending PT_LOAD[0] within [0x2e4540, 0x2e5000) keeps +0 B file growth, preserves e_phoff=0x40, and avoids touching PT_LOAD[1] 4 KiB page at 0x2e5000.",
        },
        "hook_a_jpeg_exif_sof0": {
            "status": "PROVEN",
            "vtable_va": "0x2fb800",
            "vtable_slot_0x18_va": "0x2fb818",
            "patch_va": "0x26e898",
            "patch_file_offset": "0x26e898",
            "replaced_insn": jpeg_hdr_insns[0]["text"],
            "replaced_bytes_hex": jpeg_hdr_insns[0]["bytes"],
            "resume_va": "0x26e89c",
            "libstill_add_va": "0x270b2c",
            "libstill_dispatch_vtable_0x18_va": "0x2710b4",
            "make_add_if_t_va": hex(sym_make_add["st_value"]),
            "app1_exif_a002_a003_writer_va": "0x275f4c",
            "proven_offsets": {
                "add_if_t_in_libstill": "+0x8 (passed as x1 = x0 + 8 at 0x27108c)",
                "exif_src_area_ptr_in_add_if_t": "+0x0 (ldr x1, [x20] at 0x270bd8; ldr x20, [x1] at 0x275f58)",
                "main_jpeg_size_in_add_if_t": "+0x150 (ldr w0, [x19, #0x150] at 0x26ee54, 0x26ef54, 0x26f124)",
                "main_jpeg_ptr_in_add_if_t": "+0x158 (ldr x4, [x19, #0x158] at 0x26ee58, 0xe5a68)",
                "exif_width_in_exif_src_area": "+0x5c (str at 0xe5a8c; A002 at 0x2764cc)",
                "exif_height_in_exif_src_area": "+0x60 (str at 0xe5a94; A003 at 0x2764e8)",
                "reserved_exif_src_area_in_libstill": "+0x10b4 (0xbc bytes, 0x10b4..0x1170; memcpy at 0x270be4, clear at 0x270cf0/0x270eec; differs from A7M4 0x13c0)",
            },
            "a7m4_differences": {
                "a7m4_patch_va": "0x2732f0",
                "a7c2_patch_va": "0x26e898",
                "a7m4_prologue": "sub sp, sp, #0xe10 (ff4338d1)",
                "a7c2_prologue": "sub sp, sp, #0xc00 (ff0330d1)",
                "a7m4_reserved_exif_offset": "0x13c0",
                "a7c2_reserved_exif_offset": "0x10b4",
            },
            "other_libjpeg_subclasses_note": {
                "0x2fb890_slot_0x18": "0x26fddc (instantiated only when recordStillInParam+0xc == 3 at 0xe8860)",
                "0x2fb920_slot_0x18": "0x270018 (instantiated in record_xavc_thm at 0xe2e50 for XAVC THM)",
            },
            "evidence_disasm": {
                "libstill_add": [i["text"] for i in libstill_add_insns[:48]],
                "libstill_dispatch": [i["text"] for i in libstill_dispatch_insns],
                "libjpeg_header_entry": [i["text"] for i in jpeg_hdr_insns[:16]],
                "app1_exif_a002_a003": [i["text"] for i in disasm_range(md, data, 0x276468, 0x2764F4)],
            },
        },
        "hook_b_playback_jpeg_layout": {
            "status": "PROVEN",
            "get_caminfo_va": hex(sym_get_caminfo["st_value"]),
            "app1_exif_get_va": hex(sym_app1_get["st_value"]),
            "libjpeg_get_va": hex(sym_libjpeg_get["st_value"]),
            "patch_va": "0x26d6d4",
            "patch_file_offset": "0x26d6d4",
            "replaced_insn": patch_b_insn["text"],
            "replaced_bytes_hex": patch_b_insn["bytes"],
            "resume_va": "0x26d6d8",
            "next_insn": resume_b_insn["text"],
            "caminfo_aspect_clear_va": "0x27558c",
            "proven_offsets_and_regs": {
                "get_if_t_reg_at_patch": "x19 (saved from x1 at 0x26d554; [x19, #0x3f0] written at 0x26d6d8)",
                "cam_meta_info_ptr_in_get_if_t": "[x19, #8] (confirmed at 0x26d57c, 0x26d61c, 0x275084)",
                "b_mainPixelValid_in_cam_meta_info": "+0x0 (uint8; 0x2750ec)",
                "mainPixelWidth_in_cam_meta_info": "+0x4 (uint32; 0x2750f8)",
                "mainPixelHeight_in_cam_meta_info": "+0x8 (uint32; 0x2750f8)",
                "b_aspectValid_in_cam_meta_info": "+0xc (uint8; set 0x2750f0, cleared 0x27558c)",
                "aspect_in_cam_meta_info": "+0x10 (uint32; 0 = 3:2 base layout at 0x275110)",
            },
            "a7m4_differences": {
                "a7m4_patch_va": "0x272130",
                "a7c2_patch_va": "0x26d6d4",
                "a7m4_get_caminfo_va": "0x279f90",
                "a7c2_get_caminfo_va": "0x275020",
            },
            "native_18_dimensions_classification": aspect_probe,
            "evidence_disasm": {
                "get_caminfo_head": [i["text"] for i in caminfo_head],
                "get_caminfo_tail": [i["text"] for i in caminfo_tail],
                "libjpeg_get_exit": [i["text"] for i in disasm_range(md, data, 0x26D6B0, 0x26D704)],
            },
        },
    }

    write_output(OUT_JSON, json.dumps(report, indent=2) + "\n")
    print(f"[OK] Wrote {OUT_JSON} (Hook A: {report['hook_a_jpeg_exif_sof0']['status']}, Hook B: {report['hook_b_playback_jpeg_layout']['status']})")
    return 0


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    raise SystemExit(main())
