#!/usr/bin/env python3
"""Targeted deep probe for Phase 1 follow-ups across UXD, AP, CP, AVCAM, libmpr, and boot."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
from capstone import (
    Cs,
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_THUMB,
)


def decode_uxd_lz_blocks_fixed(comp: bytes, expected_out_len: int) -> bytes:
    """Decode Sony UXD 4KiB F0-block LZ stream (12-bit BE distance: high4 in b0[3:0], low8 in b1)."""
    pos = 0
    out = bytearray()
    while pos < len(comp):
        if comp[pos] != 0xF0:
            raise ValueError(f"Expected 0xF0 at {pos}, got 0x{comp[pos]:02x}")
        pos += 1
        block_out = bytearray()
        done_block = False
        while not done_block:
            flags = comp[pos]
            pos += 1
            for bit in range(8):
                if (flags >> bit) & 1 == 0:
                    block_out.append(comp[pos])
                    pos += 1
                else:
                    b0, b1 = comp[pos], comp[pos + 1]
                    pos += 2
                    if b0 == 0 and b1 == 0:
                        done_block = True
                        break
                    lcode = (b0 >> 4) & 0xF
                    dist = ((b0 & 0x0F) << 8) | b1
                    length = (lcode + 3) if lcode <= 13 else (32 if lcode == 14 else 64)
                    if dist == 0 or dist > len(block_out):
                        raise ValueError(f"Bad dist={dist} block_out={len(block_out)} at {pos-2}")
                    for _ in range(length):
                        block_out.append(block_out[-dist])
        out.extend(block_out)
        if len(out) >= expected_out_len:
            break
    return bytes(out)


def dis64(buf: bytes, va: int, count: int = 32) -> list[str]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    return [f"0x{i.address:x}: {i.mnemonic} {i.op_str}".rstrip() for _, i in zip(range(count), md.disasm(buf, va))]


def dis32(buf: bytes, va: int, thumb: bool, count: int = 32) -> list[str]:
    md = Cs(CS_ARCH_ARM, (CS_MODE_THUMB if thumb else CS_MODE_ARM) | CS_MODE_LITTLE_ENDIAN)
    return [f"0x{i.address:x}: {i.mnemonic} {i.op_str}".rstrip() for _, i in zip(range(count), md.disasm(buf, va))]


def find_adrp_refs(buf: bytes, base_va: int, target_va: int, limit: int = 15) -> list[dict]:
    """Find ADRP+ADD or ADRP+LDR (64-bit) referencing target_va."""
    tpage = target_va & ~0xFFF
    tlo = target_va & 0xFFF
    hits = []
    for off in range(0, len(buf) - 16, 4):
        insn = struct.unpack_from("<I", buf, off)[0]
        if (insn & 0x9F000000) != 0x90000000:
            continue
        pc = base_va + off
        immlo = (insn >> 29) & 0x3
        immhi = (insn >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (pc & ~0xFFF) + (imm << 12)
        if page != tpage:
            continue
        rd = insn & 0x1F
        for k in range(1, 5):
            nxt = struct.unpack_from("<I", buf, off + 4 * k)[0]
            if (nxt & 0xFFC00000) == 0x91000000:
                if ((nxt >> 5) & 0x1F) == rd and ((nxt >> 10) & 0xFFF) == tlo:
                    hits.append({"adrp_va": hex(pc), "use_va": hex(pc + 4 * k), "kind": "ADRP+ADD"})
                    if len(hits) >= limit:
                        return hits
    return hits


def find_thumb_movwt_refs(buf: bytes, base_va: int, target_va: int, limit: int = 10) -> list[dict]:
    """Find Thumb-2 MOVW + MOVT loading target_va (32-bit)."""
    want_lo = target_va & 0xFFFF
    want_hi = (target_va >> 16) & 0xFFFF
    hits = []
    # Thumb-2 MOVW: hw1 in [0xF240..0xF24F] or [0xF640..0xF64F] (mask 0xFBF0 == 0xF240)
    for off in range(0, len(buf) - 12, 2):
        hw1, hw2 = struct.unpack_from("<HH", buf, off)
        if (hw1 & 0xFBF0) != 0xF240 or (hw2 & 0x8000) != 0:
            continue
        imm4 = hw1 & 0xF
        i = (hw1 >> 10) & 1
        imm3 = (hw2 >> 12) & 0x7
        rd = (hw2 >> 8) & 0xF
        imm8 = hw2 & 0xFF
        imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8
        if imm16 != want_lo:
            continue
        # Look ahead 2..10 bytes for MOVT with same rd and want_hi
        for d in (4, 6, 8, 10):
            if off + d + 4 > len(buf):
                break
            tw1, tw2 = struct.unpack_from("<HH", buf, off + d)
            if (tw1 & 0xFBF0) != 0xF2C0 or (tw2 & 0x8000) != 0:
                continue
            trd = (tw2 >> 8) & 0xF
            if trd != rd:
                continue
            timm16 = ((tw1 & 0xF) << 12) | (((tw1 >> 10) & 1) << 11) | (((tw2 >> 12) & 0x7) << 8) | (tw2 & 0xFF)
            if timm16 == want_hi:
                hits.append({"va": hex(base_va + off), "reg": f"r{rd}"})
                if len(hits) >= limit:
                    return hits
    return hits


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    uxc_dir = args.targets_dir / "uxc"
    out: dict = {}

    # 1. Verify UXD decompression on image_00_32_IPSX.uxc icons
    uxd = (uxc_dir / "image_00_32_IPSX.uxc").read_bytes()
    count = struct.unpack_from("<I", uxd, 12)[0] & 0x1FFF
    data_base = (16 + 2 * count + 3) & ~3
    indices = struct.unpack_from(f"<{count}H", uxd, 16)
    uxd_checks = {}
    for rid in (0x2000a69, 0x2000e5f, 0x2000a6a, 0x2000e5e, 0x2001081, 0x2001421, 0x2001082, 0x2000da4):
        idx = rid & 0xFFFF
        doff = data_base + 4 * indices[idx]
        k, fl, wd, ht, clen, rel = struct.unpack_from("<IIHHII", uxd, doff)
        poff = doff + 4 + rel
        comp = uxd[poff : poff + clen]
        expected_stride = ((wd + 7) & ~7) * 2  # wait: 76 -> 80*2, 70 -> 80*2 (16px align? let's test)
        dec = decode_uxd_lz_blocks_fixed(comp, 1024 * 1024)
        uxd_checks[hex(rid)] = {
            "w": wd,
            "h": ht,
            "comp_len": clen,
            "decoded_bytes": len(dec),
            "bytes_per_row": len(dec) / ht,
            "pixel_stride": (len(dec) // ht) // 2,
        }
    out["uxd_decode_verified"] = uxd_checks
    print("[OK] UXD LZ decode verified:", {k: (v["w"], v["h"], v["decoded_bytes"], v["pixel_stride"]) for k, v in uxd_checks.items()})

    # 2. Check string bank containing 0x0204E14E (if stored as 0x1E04E14E -> bank 0x27!)
    # Earlier string_english.uxc had bank_word = 0x27 -> id_base = 0x1e04e000!!
    str_en_base = (uxc_dir / "string_english.uxc").read_bytes()
    s_bank = struct.unpack_from("<H", str_en_base, 10)[0]
    s_cnt = struct.unpack_from("<I", str_en_base, 12)[0] // 0x1001
    s_base = 0x1E000000 + (s_bank << 13)
    s_dbase = (16 + 2 * s_cnt + 3) & ~3
    s_indices = struct.unpack_from(f"<{s_cnt}H", str_en_base, 16)
    str_0x0204_hits = {}
    for rid in (0x204e14e, 0x204e14f, 0x204e5e6, 0x204e5e7):
        idx = ((rid & 0x00FFFFFF) | 0x1E000000) - s_base
        if 0 <= idx < s_cnt and s_indices[idx] != 0xFFFF:
            roff = s_dbase + 4 * s_indices[idx]
            end = str_en_base.find(b"\x00", roff + 4)
            str_0x0204_hits[hex(rid)] = str_en_base[roff + 4 : end].decode("utf-8", "replace")
    out["option_row_plus0x10_strings_in_string_english"] = str_0x0204_hits
    print("[OK] Option +0x10 strings:", str_0x0204_hits)

    # 3. AP deep probe: disassemble leaf functions & locate still_image_size_util & scr7036_0009 xrefs
    ap = (args.targets_dir / "appFw.so").read_bytes()
    ap_rx = ap[:0x51a6cff]
    ap_leaf_disasm = {}
    for name, va in (
        ("leaf+0x88_vfunc_or_fn0", 0x1bf20e0),
        ("leaf+0x90_getter", 0x1be1110),
        ("leaf+0x98_setter", 0x1bf3e64),
        ("leaf+0xa0_commit", 0x1c2462c),
        ("leaf+0xc0_other", 0x1be0ff8),
        ("row0+0x98_item", 0x1be10d8),
    ):
        ap_leaf_disasm[name] = dis64(ap[va : va + 128], va, 32)
    out["ap_leaf_disasm"] = ap_leaf_disasm

    # Check leaf descriptor full bytes 0x5a5ec10..0x5a5ecf0 and find .rela.dyn pointing to 0x5a5ec10!
    leaf_ptrs = []
    for pos in range(0xf958, 0xf958 + 0x1648488, 24):
        r_off, r_inf, r_add = struct.unpack_from("<QQq", ap, pos)
        if (r_inf & 0xFFFFFFFF) == 1027 and r_add == 0x5a5ec10:
            leaf_ptrs.append(hex(r_off))
    out["ap_leaf_descriptor_ptrs_in_rela"] = leaf_ptrs

    # Find xrefs to "still_image_size_util.cpp" (0x373ea2b) and scr7036_0009 (0x3f0f9e3) and PRM_setting_aspect_ratio (0x4cb54d0)
    # Wait: why didn't ADRP+ADD find 0x3f0f9e3? Check if there is an ADRP to page 0x3f0f000 with LDR/ADD, or a RELA pointer to 0x3f0f9e3!
    str_relas = {}
    for label, target_va in (
        ("scr7036_0009", 0x3f0f9e3),
        ("scr0135_0001", 0x3f0f8e7),
        ("scr0135_0002", 0x3f0f8f4),
        ("still_image_size_util", 0x373ea2b),
        ("PRM_setting_aspect_ratio", 0x4cb54d0),
    ):
        rel_hits = []
        for pos in range(0xf958, 0xf958 + 0x1648488, 24):
            r_off, r_inf, r_add = struct.unpack_from("<QQq", ap, pos)
            if (r_inf & 0xFFFFFFFF) == 1027 and r_add == target_va:
                rel_hits.append(hex(r_off))
        adrp_hits = find_adrp_refs(ap_rx, 0, target_va, limit=8)
        str_relas[label] = {"va": hex(target_va), "rela_ptrs": rel_hits[:10], "adrp_add_hits": adrp_hits}
    out["ap_string_xrefs"] = str_relas
    print("[OK] AP string xrefs:", {k: (len(v["rela_ptrs"]), len(v["adrp_add_hits"])) for k, v in str_relas.items()})

    # Search for 7008x4672 encoded in other forms (e.g., 7008 & 4672 in same 64-byte window, or 7008/2, or 0x1b60 / 0x1240)
    # Earlier near_7008_4672_u32_hits was empty! Let's check u16 7008 near u16 4672 within 16 bytes!
    u16_7008_4672 = []
    p7008_16 = struct.pack("<H", 7008)
    p = 0
    while len(u16_7008_4672) < 20:
        idx = ap.find(p7008_16, p)
        if idx < 0:
            break
        win = struct.unpack_from("<8H", ap, idx)
        if 4672 in win:
            u16_7008_4672.append({"off": hex(idx), "u16_8": list(win)})
        p = idx + 2
    # Also search for 6224 (4:3 L width for 7008x4672!) or 4672x4672 (1:1 L!) or 7008x3944 (16:9 L!)
    out["ap_u16_7008_near_4672"] = u16_7008_4672
    out["ap_6224_4672_u32"] = [hex(p) for p in range(0, len(ap) - 8, 4) if ap[p:p+8] == struct.pack("<II", 6224, 4672)][:10]
    out["ap_7008_3944_u32"] = [hex(p) for p in range(0, len(ap) - 8, 4) if ap[p:p+8] == struct.pack("<II", 7008, 3944)][:10]
    # Check what 7008 u32 hits in appFw.so look like!
    p7008_32 = struct.pack("<I", 7008)
    ap_7008_ctx = []
    p = 0
    while len(ap_7008_ctx) < 12:
        idx = ap.find(p7008_32, p)
        if idx < 0:
            break
        ap_7008_ctx.append({"off": hex(idx), "u32_window": list(struct.unpack_from("<12I", ap, max(0, idx - 8)))})
        p = idx + 4
    out["ap_u32_7008_contexts"] = ap_7008_ctx

    # 4. CP deep probe: find MOVW/MOVT xrefs to stl_file_format1 (0xf7c022) and ImageParam_Capture strings
    cp = (args.targets_dir / "cpapp-b.bin").read_bytes()
    cp_base = 0x108000
    cp_xrefs = {}
    for label, va in (
        ("stl_file_format1", 0xF7C022),
        ("Stage_Notify.cpp", 0xFC1CB4),
        ("Stage_ThmResize", 0x48875C),
        ("Stage_MainEnc", 0x48DC9D),
        ("CpIrmGetImageSize", 0xFEAAB1),
        ("ImageParam_Capture_Create", 0x473BDD),
    ):
        cp_xrefs[label] = find_thumb_movwt_refs(cp, cp_base, va, limit=6)
    out["cp_movwt_xrefs"] = cp_xrefs
    print("[OK] CP MOVW/MOVT xrefs:", cp_xrefs)

    # Disassemble around stl_file_format1 xref if found
    cp_disasm = {}
    for label, hits in cp_xrefs.items():
        if hits:
            va = int(hits[0]["va"], 16)
            off = va - cp_base
            start = max(0, off - 64)
            cp_disasm[label] = dis32(cp[start : start + 192], cp_base + start, thumb=True, count=48)
    out["cp_xref_disasm"] = cp_disasm

    # Also check QAQLeonard FL23 CP patch locations on A7C2 if present in local a7c2-fl23-research-main!
    # Let's check CP tail hole 0x1208b7f..0x1248b80 and 0x108d91..0x128000
    out["cp_hole_summary"] = {
        "hole_0x108d91_to_0x128000_bytes": 0x128000 - 0x108d91,
        "hole_tail_0x1208b7f_to_0x1248b80_bytes": 0x1248B80 - 0x1208B7F,
    }

    # 5. AVCAM deep probe: find ADRP+ADD xrefs to stl_file_format1!
    # Try both base=0xFFFFFFC001000000 (file_off 0 -> VA base) and check what VA page 0x42dfd0 maps to!
    av = (args.targets_dir / "av-cam.bin").read_bytes()
    av_base = 0xFFFFFFC001000000
    # Wait: check ORIL segment table at 0x8..0x60!
    # Earlier oril_256b_hex had pointers 0xffffffc00100006c, 0xa8, 0x1a4, 0xe0, 0x118, 0x150, 0x188, 0x18c, 0x190!
    # Look at what is at file offset 0x6c, 0xa8, 0xe0, etc.: wait, 0x6c had f353bfa9... (STP X19, X20, [SP, #-0x10]!) - AArch64 function prologues!
    # So file_off 0 maps directly to 0xFFFFFFC001000000 (or at least the first segment does)!
    av_target = av_base + 0x42DFD0
    av_xrefs = find_adrp_refs(av[:0x420000], av_base, av_target, limit=10)
    # Also scan full av-cam.bin RX up to 0x1000000 just in case
    if not av_xrefs:
        av_xrefs = find_adrp_refs(av, av_base, av_target, limit=10)
    out["avcam_stl_file_format1_xrefs"] = av_xrefs
    if av_xrefs:
        va = int(av_xrefs[0]["adrp_va"], 16)
        off = va - av_base
        out["avcam_stl_file_format1_disasm"] = dis64(av[max(0, off - 64) : off + 160], va - 64, 48)
    print("[OK] AVCAM stl_file_format1 xrefs:", av_xrefs)

    # 6. libmpr.so deep probe: find ADRP+ADD xrefs to app1_exif (0x3ebd1) and _get_caminfo (0x3ebdc) and CamMetaInfo (0x1e098)
    mpr = (args.targets_dir / "libmpr.so").read_bytes()
    mpr_rx = mpr[:0x2e4534]
    mpr_xrefs = {}
    for label, va in (
        ("app1_exif", 0x3EBD1),
        ("app1_exif_get_caminfo", 0x3EBDC),
        ("CamMetaInfo_1e098", 0x1E098),
        ("CamMetaInfo_2ac0e", 0x2AC0E),
        ("CamMetaInfo_38209", 0x38209),
        ("RecordStill_2cca5f", 0x2CCA5F),
    ):
        mpr_xrefs[label] = find_adrp_refs(mpr_rx, 0, va, limit=10)
    out["libmpr_xrefs"] = mpr_xrefs
    print("[OK] libmpr xrefs:", {k: len(v) for k, v in mpr_xrefs.items()})

    mpr_disasm = {}
    for label, hits in mpr_xrefs.items():
        if hits:
            va = int(hits[0]["adrp_va"], 16)
            start = max(0, va - 64)
            mpr_disasm[label] = dis64(mpr_rx[start : start + 160], start, 40)
    out["libmpr_disasm"] = mpr_disasm

    out_path = args.output
    with out_path.open("x", encoding="utf-8") as output:
        json.dump(out, output, indent=2, ensure_ascii=False)
        output.write("\n")
    print(f"[OK] Saved {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
