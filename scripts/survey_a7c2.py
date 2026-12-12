#!/usr/bin/env python3
"""Phase 1 deep reverse-engineering survey of Sony ILCE-7CM2 (A7C II) 2.01.

Pure offline read-only analysis using pyelftools + capstone.
Compares A7C2 2.01 structures against Erlla's A7M4 6.02 custom aspect-ratio layout.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct
from capstone import (
    Cs,
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_THUMB,
)
from elftools.elf.elffile import ELFFile


def decode_uxd_lz_blocks(comp: bytes, expected_out_len: int) -> bytes:
    """Decode Sony UXD 4KiB F0-block LZ stream (per Erlla IMPLEMENTATION.md §2.2)."""
    pos = 0
    out = bytearray()
    while pos < len(comp) and len(out) < expected_out_len:
        if comp[pos] != 0xF0:
            raise ValueError(f"Expected block start 0xF0 at {pos}, got 0x{comp[pos]:02x}")
        pos += 1
        block_out = bytearray()
        done_block = False
        while not done_block:
            if pos >= len(comp):
                raise ValueError("Unexpected EOF reading flag byte")
            flags = comp[pos]
            pos += 1
            for bit in range(8):
                if (flags >> bit) & 1 == 0:
                    if pos >= len(comp):
                        raise ValueError("Unexpected EOF reading literal")
                    block_out.append(comp[pos])
                    pos += 1
                else:
                    if pos + 2 > len(comp):
                        raise ValueError("Unexpected EOF reading back-ref")
                    b0, b1 = comp[pos], comp[pos + 1]
                    pos += 2
                    if b0 == 0 and b1 == 0:
                        done_block = True
                        break
                    val = b0 | (b1 << 8)
                    dist = val & 0x0FFF
                    lcode = (val >> 12) & 0xF
                    length = (lcode + 3) if lcode <= 13 else (32 if lcode == 14 else 64)
                    if dist == 0 or dist > len(block_out):
                        raise ValueError(
                            f"Invalid back-ref dist={dist} (block_out={len(block_out)}) at {pos-2}"
                        )
                    for _ in range(length):
                        block_out.append(block_out[-dist])
        out.extend(block_out)
    return bytes(out)


def parse_string_uxc(path: Path) -> dict:
    raw = path.read_bytes()
    magic = raw[:8]
    if magic[:4] != b"uxc\x07":
        raise ValueError(f"{path.name}: bad magic {magic!r}")
    field8, bank_word = struct.unpack_from("<HH", raw, 8)
    raw_count = struct.unpack_from("<I", raw, 12)[0]
    count = raw_count // 0x1001
    rem = raw_count % 0x1001
    id_base = 0x1E000000 + (bank_word << 13)
    data_base = (16 + 2 * count + 3) & ~3
    indices = struct.unpack_from(f"<{count}H", raw, 16)
    empty_count = sum(1 for x in indices if x == 0xFFFF)

    def lookup(runtime_id: int) -> dict:
        stored_target = (runtime_id & 0x00FFFFFF) | 0x1E000000
        idx = stored_target - id_base
        if not (0 <= idx < count):
            return {"runtime_id": hex(runtime_id), "in_bank": False}
        word = indices[idx]
        if word == 0xFFFF:
            return {"runtime_id": hex(runtime_id), "in_bank": True, "empty": True, "index": idx}
        rec_off = data_base + 4 * word
        stored_id = struct.unpack_from("<I", raw, rec_off)[0]
        end = raw.find(b"\x00", rec_off + 4)
        text = raw[rec_off + 4 : end].decode("utf-8", errors="replace")
        return {
            "runtime_id": hex(runtime_id),
            "in_bank": True,
            "empty": False,
            "index": idx,
            "stored_id": hex(stored_id),
            "text": text,
        }

    known = {hex(rid): lookup(rid) for rid in (0x0200A094, 0x0200A114, 0x0200A095, 0x0200A113)}
    probe_slots = {hex(rid): lookup(rid) for rid in range(0x0200AB58, 0x0200AB70)}
    return {
        "file": path.name,
        "bytes": len(raw),
        "field8": hex(field8),
        "bank_word": hex(bank_word),
        "id_base": hex(id_base),
        "count": count,
        "count_mod_0x1001": rem,
        "data_base": hex(data_base),
        "empty_slots": empty_count,
        "known_aspect_strings": known,
        "probe_0x0200AB58_6F": probe_slots,
    }


def parse_image_uxd(path: Path, query_ids: list[int]) -> dict:
    raw = path.read_bytes()
    if raw[:4] != b"uxd\x07":
        raise ValueError(f"{path.name}: bad magic {raw[:8]!r}")
    field8, bank_word = struct.unpack_from("<HH", raw, 8)
    raw_count = struct.unpack_from("<I", raw, 12)[0]
    count = raw_count & 0x1FFF
    hi_count = raw_count >> 13
    id_base = 0x1A000000 + (bank_word << 13)
    data_base = (16 + 2 * count + 3) & ~3
    indices = struct.unpack_from(f"<{count}H", raw, 16)
    empty_indices = [i for i, x in enumerate(indices) if x == 0xFFFF]
    trailing_zeros = 0
    i = len(raw) - 1
    while i >= 0 and raw[i] == 0:
        trailing_zeros += 1
        i -= 1

    # Find max end offset of existing payloads (assuming descriptor +16 is rel to desc+4)
    max_payload_end = 0
    valid_descs = 0
    nine_patch_descs = 0
    for idx, word in enumerate(indices):
        if word == 0xFFFF:
            continue
        desc_off = data_base + 4 * word
        if desc_off + 20 > len(raw):
            continue
        key, flags, w, h, comp_len, rel_off = struct.unpack_from("<IIHHII", raw, desc_off)
        valid_descs += 1
        if flags & 0x00010000:
            nine_patch_descs += 1
        payload_start = desc_off + 4 + rel_off
        payload_end = payload_start + comp_len
        if payload_end <= len(raw) and payload_end > max_payload_end:
            max_payload_end = payload_end

    # Check if 0x1E90..0x1EA0 are free in this container
    probe_free = {
        hex(0x02000000 + (bank_word << 13) + idx): (indices[idx] == 0xFFFF if idx < count else "OOB")
        for idx in range(0x1E8C, 0x1EA4)
    }

    items = {}
    for rid in query_ids:
        stored_target = (rid & 0x00FFFFFF) | 0x1A000000
        idx = stored_target - id_base
        if not (0 <= idx < count):
            continue
        word = indices[idx]
        if word == 0xFFFF:
            items[hex(rid)] = {"index": idx, "empty": True}
            continue
        desc_off = data_base + 4 * word
        key, flags, w, h, comp_len, rel_off = struct.unpack_from("<IIHHII", raw, desc_off)
        payload_off = desc_off + 4 + rel_off
        comp = raw[payload_off : payload_off + comp_len]
        stride = ((w + 7) & ~7) * 2  # guess 8-px aligned 16bpp; verify against decoded len
        lz_ok = False
        decoded_len = None
        lz_err = None
        try:
            # Try decoding all blocks until comp ends
            dec = decode_uxd_lz_blocks(comp, 1024 * 1024)
            decoded_len = len(dec)
            lz_ok = True
        except Exception as e:
            lz_err = str(e)
        items[hex(rid)] = {
            "index": idx,
            "desc_off": hex(desc_off),
            "key": hex(key),
            "flags": hex(flags),
            "w": w,
            "h": h,
            "comp_len": comp_len,
            "rel_off": hex(rel_off),
            "payload_off": hex(payload_off),
            "first_bytes": comp[:8].hex(),
            "lz_f0_decode_ok": lz_ok,
            "decoded_bytes": decoded_len,
            "lz_err": lz_err,
        }

    return {
        "file": path.name,
        "bytes": len(raw),
        "field8": hex(field8),
        "bank_word": hex(bank_word),
        "id_base": hex(id_base),
        "count": count,
        "hi_count": hi_count,
        "data_base": hex(data_base),
        "empty_slot_count": len(empty_indices),
        "empty_slot_sample": [hex(x) for x in empty_indices[:12]],
        "trailing_zero_bytes": trailing_zeros,
        "max_payload_end": hex(max_payload_end),
        "valid_descs": valid_descs,
        "nine_patch_flag_hits": nine_patch_descs,
        "probe_0x1E8C_0x1EA3": probe_free,
        "queried_icons": items,
    }


def elf_summary(path: Path) -> tuple[dict, list[dict], callable, callable]:
    raw = path.read_bytes()
    with path.open("rb") as f:
        elf = ELFFile(f)
        hdr = elf.header
        phdrs = []
        loads = []
        dyn_info = {}
        for i, seg in enumerate(elf.iter_segments()):
            h = seg.header
            row = {
                "idx": i,
                "type": h.p_type,
                "flags": h.p_flags,
                "offset": h.p_offset,
                "vaddr": h.p_vaddr,
                "filesz": h.p_filesz,
                "memsz": h.p_memsz,
                "align": h.p_align,
            }
            phdrs.append(row)
            if h.p_type == "PT_LOAD":
                loads.append((h.p_vaddr, h.p_vaddr + h.p_filesz, h.p_offset, h.p_flags, h.p_memsz))
            elif h.p_type == "PT_DYNAMIC":
                for tag in seg.iter_tags():
                    t = tag.entry.d_tag
                    if t in ("DT_RELA", "DT_RELASZ", "DT_RELAENT", "DT_STRTAB", "DT_SYMTAB", "DT_STRSZ", "DT_INIT", "DT_INIT_ARRAY"):
                        dyn_info[t] = tag.entry.d_val

    def va2off(va: int) -> int | None:
        for a, b, o, _, _ in loads:
            if a <= va < b:
                return o + (va - a)
        return None

    def off2va(off: int) -> int | None:
        for a, b, o, _, _ in loads:
            sz = b - a
            if o <= off < o + sz:
                return a + (off - o)
        return None

    e_phoff = hdr["e_phoff"]
    e_phentsize = hdr["e_phentsize"]
    e_phnum = hdr["e_phnum"]
    ph_end = e_phoff + e_phnum * e_phentsize
    after_ph = raw[ph_end : ph_end + 256]
    zero_after_ph = 0
    for b in after_ph:
        if b == 0:
            zero_after_ph += 1
        else:
            break

    # Check tail zeros of RX (PT_LOAD[0]) and end of file
    rx_end_off = loads[0][2] + (loads[0][1] - loads[0][0])
    rx_tail_zeros = 0
    for p in range(rx_end_off - 1, max(0, rx_end_off - 65536), -1):
        if raw[p] == 0:
            rx_tail_zeros += 1
        else:
            break

    eof_zeros = 0
    for p in range(len(raw) - 1, max(0, len(raw) - 65536), -1):
        if raw[p] == 0:
            eof_zeros += 1
        else:
            break

    # Max VA
    max_va = max(a + msz for a, _, _, _, msz in loads)
    info = {
        "bytes": len(raw),
        "e_phoff": hex(e_phoff),
        "e_phnum": e_phnum,
        "e_phentsize": e_phentsize,
        "ph_end": hex(ph_end),
        "zero_bytes_after_phdr": zero_after_ph,
        "phdr_room_for_new_segments": zero_after_ph // e_phentsize,
        "rx_end_off": hex(rx_end_off),
        "rx_tail_zeros": rx_tail_zeros,
        "eof_zeros": eof_zeros,
        "max_va": hex(max_va),
        "pt_load": [
            {
                "flags": x["flags"],
                "off": hex(x["offset"]),
                "vaddr": hex(x["vaddr"]),
                "filesz": hex(x["filesz"]),
                "memsz": hex(x["memsz"]),
            }
            for x in phdrs
            if x["type"] == "PT_LOAD"
        ],
        "dynamic": {k: hex(v) for k, v in dyn_info.items()},
    }
    return info, phdrs, va2off, off2va


def disasm_arm64(buf: bytes, va: int, count: int = 24) -> list[str]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    return [f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".rstrip() for _, insn in zip(range(count), md.disasm(buf, va))]


def disasm_arm(buf: bytes, va: int, thumb: bool, count: int = 24) -> list[str]:
    md = Cs(CS_ARCH_ARM, (CS_MODE_THUMB if thumb else CS_MODE_ARM) | CS_MODE_LITTLE_ENDIAN)
    return [f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".rstrip() for _, insn in zip(range(count), md.disasm(buf, va))]


def find_adrp_add_xrefs_arm64(rx_bytes: bytes, rx_va_base: int, target_va: int, max_hits: int = 20) -> list[dict]:
    """Scan AArch64 RX code for ADRP Xd, page + ADD/LDR referencing target_va."""
    target_page = target_va & ~0xFFF
    target_lo = target_va & 0xFFF
    hits = []
    # Scan 4-byte aligned instructions
    for off in range(0, len(rx_bytes) - 8, 4):
        insn = struct.unpack_from("<I", rx_bytes, off)[0]
        # ADRP: op=1 (bit31), bits[28:24]=10000 -> (insn & 0x9F000000) == 0x90000000
        if (insn & 0x9F000000) != 0x90000000:
            continue
        pc = rx_va_base + off
        immlo = (insn >> 29) & 0x3
        immhi = (insn >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (pc & ~0xFFF) + (imm << 12)
        if page != target_page:
            continue
        rd = insn & 0x1F
        # Check next few instructions for ADD Xn, Xd, #imm12
        for k in range(1, 5):
            if off + 4 * k >= len(rx_bytes):
                break
            nxt = struct.unpack_from("<I", rx_bytes, off + 4 * k)[0]
            # ADD (immediate 64-bit): bits[31:22] == 0b1001000100 (0x91000000 mask 0xFFC00000, shift=0)
            if (nxt & 0xFFC00000) == 0x91000000:
                rn = (nxt >> 5) & 0x1F
                imm12 = (nxt >> 10) & 0xFFF
                if rn == rd and imm12 == target_lo:
                    hits.append({"va": hex(pc), "add_va": hex(pc + 4 * k), "reg": f"x{nxt & 0x1F}"})
                    if len(hits) >= max_hits:
                        return hits
    return hits


def survey_ap(ap_path: Path) -> tuple[dict, list[int]]:
    raw = ap_path.read_bytes()
    info, phdrs, va2off, off2va = elf_summary(ap_path)

    # 1. Dump the 4 aspect rows at file offset 0x5983618, stride 0xB8
    table_off = 0x5983618
    table_va = off2va(table_off)
    stride = 0xB8
    rows_dump = []
    icon_ids_found = set()
    for r in range(4):
        base = table_off + r * stride
        words = struct.unpack_from(f"<{stride // 4}I", raw, base)
        nz = {f"+0x{i*4:02x}": hex(v) for i, v in enumerate(words) if v != 0 and v != 0x10001}
        rows_dump.append({"row": r, "off": hex(base), "va": hex(off2va(base)), "nonzero_non_10001": nz})
        for field_idx in (3, 4, 8, 9, 10, 11):
            v = words[field_idx]
            if 0x02000000 <= v <= 0x02FFFFFF:
                icon_ids_found.add(v)

    # 2. Scan .rela.dyn for R_AARCH64_RELATIVE referencing table_va or row VAs
    rela_va = int(info["dynamic"]["DT_RELA"], 16)
    relasz = int(info["dynamic"]["DT_RELASZ"], 16)
    rela_off = va2off(rela_va)
    relas_to_table = []
    rela_by_target_va: dict[int, int] = {}
    for pos in range(rela_off, rela_off + relasz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == 1027:  # R_AARCH64_RELATIVE
            rela_by_target_va[r_offset] = r_addend
            if table_va <= r_addend < table_va + 4 * stride:
                relas_to_table.append({"r_offset_va": hex(r_offset), "r_addend": hex(r_addend)})

    # 3. Inspect leaf descriptor around the first matching r_offset
    leaf_desc = None
    leaf_funcs = {}
    if relas_to_table:
        ref_va = int(relas_to_table[0]["r_offset_va"], 16)
        # In A7M4, +0x58 holds option table pointer; probe ref_va - 0x90 .. ref_va + 0x60
        base_va = ref_va - 0x58
        base_off = va2off(base_va)
        leaf_words = struct.unpack_from("<40I", raw, base_off - 0x20)
        leaf_relas = {
            f"off_rel_{delta:+#x}": hex(rela_by_target_va[ref_va + delta])
            for delta in range(-0x80, 0x80, 4)
            if (ref_va + delta) in rela_by_target_va
        }
        # Also dump raw u32s around ref_va (-0x60 .. +0x50)
        raw_around = {
            f"{delta:+#x}": hex(struct.unpack_from("<I", raw, va2off(ref_va + delta))[0])
            for delta in range(-0x60, 0x50, 4)
        }
        leaf_desc = {
            "table_ref_va": hex(ref_va),
            "relocs_around_ref": leaf_relas,
            "u32_around_ref": raw_around,
        }
        # Disassemble any RX pointers found in leaf_relas
        rx_end_va = int(info["pt_load"][0]["vaddr"], 16) + int(info["pt_load"][0]["filesz"], 16)
        for k, v_hex in leaf_relas.items():
            v = int(v_hex, 16)
            if 0x100000 <= v < rx_end_va:
                off = va2off(v)
                leaf_funcs[f"{k} ({v_hex})"] = disasm_arm64(raw[off : off + 96], v, 16)

    # 4. Search for alias/parent entries (126..129 paired with 33 or 126..129)
    # Check 8-byte pairs (126, 33), (127, 33), (128, 33), (129, 33) and (126, 126)..(129, 129)
    parent_pat = struct.pack("<8I", 126, 33, 127, 33, 128, 33, 129, 33)
    parent_hits = []
    pos = 0
    while True:
        idx = raw.find(parent_pat, pos)
        if idx < 0:
            break
        parent_hits.append({"off": hex(idx), "va": hex(off2va(idx) or 0)})
        pos = idx + 1

    alias_pat = struct.pack("<8I", 126, 126, 127, 127, 128, 128, 129, 129)
    alias_hits = []
    pos = 0
    while True:
        idx = raw.find(alias_pat, pos)
        if idx < 0:
            break
        alias_hits.append({"off": hex(idx), "va": hex(off2va(idx) or 0)})
        pos = idx + 1

    # 5. Search screen strings and xrefs
    rx_sz = int(info["pt_load"][0]["filesz"], 16)
    rx_bytes = raw[:rx_sz]
    screens = {}
    for s in (b"scr7036_0009\x00", b"scr0135_0001\x00", b"scr0135_0002\x00", b"PRM_setting_aspect_ratio\x00"):
        hits = []
        p = 0
        while True:
            idx = raw.find(s, p)
            if idx < 0:
                break
            va = off2va(idx)
            xrefs = find_adrp_add_xrefs_arm64(rx_bytes, 0, va, max_hits=10) if va else []
            hits.append({"off": hex(idx), "va": hex(va) if va else None, "adrp_add_xrefs": xrefs})
            p = idx + 1
        screens[s[:-1].decode()] = hits

    # 6. Inspect (4608, 3072) hits in appFw.so to see still size table layout
    pat_4608_3072 = struct.pack("<II", 4608, 3072)
    size_table_samples = []
    p = 0
    while len(size_table_samples) < 10:
        idx = raw.find(pat_4608_3072, p)
        if idx < 0:
            break
        ctx_u32 = struct.unpack_from("<16I", raw, max(0, idx - 16))
        size_table_samples.append({
            "off": hex(idx),
            "va": hex(off2va(idx) or 0),
            "u32_window_minus16": [x for x in ctx_u32],
        })
        p = idx + 1

    # Also search for 7008 near 4672 (within 32 bytes)
    p7008 = struct.pack("<I", 7008)
    near_7008_4672 = []
    p = 0
    while True:
        idx = raw.find(p7008, p)
        if idx < 0:
            break
        win = struct.unpack_from("<8I", raw, idx)
        if 4672 in win:
            near_7008_4672.append({"off": hex(idx), "va": hex(off2va(idx) or 0), "u32_8": list(win)})
        p = idx + 1

    # Check strings for image_*_IPSX format strings
    ipsx_fmt = [
        m.group(0).decode("ascii", "ignore")
        for m in re.finditer(rb"[^\x00]{0,30}IPSX[^\x00]{0,20}", raw)
    ]

    result = {
        "elf": info,
        "aspect_table": {
            "off": hex(table_off),
            "va": hex(table_va),
            "stride": hex(stride),
            "rows": rows_dump,
        },
        "relas_to_aspect_table": relas_to_table,
        "leaf_descriptor": leaf_desc,
        "leaf_function_disasm": leaf_funcs,
        "parent_table_126_33_hits": parent_hits,
        "alias_table_126_126_hits": alias_hits,
        "screen_and_param_xrefs": screens,
        "size_4608_3072_u32_samples": size_table_samples,
        "near_7008_4672_u32_hits": near_7008_4672,
        "ipsx_format_strings": sorted(set(ipsx_fmt)),
    }
    return result, sorted(icon_ids_found)


def find_u32_hits(buf: bytes, val: int, limit: int = 20) -> list[int]:
    pat = struct.pack("<I", val)
    res = []
    p = 0
    while len(res) < limit:
        idx = buf.find(pat, p)
        if idx < 0:
            break
        res.append(idx)
        p = idx + 1
    return res


def survey_cp(cp_path: Path) -> dict:
    raw = cp_path.read_bytes()
    base = 0x108000

    # Find zero or 0xFF padding runs >= 4096 bytes
    pad_runs = []
    for byte_val in (0x00, 0xFF):
        target = bytes([byte_val]) * 4096
        pos = 0
        while pos < len(raw):
            idx = raw.find(target, pos)
            if idx < 0:
                break
            # Align to start of run
            s = idx
            while s > 0 and raw[s - 1] == byte_val:
                s -= 1
            e = idx + 4096
            while e < len(raw) and raw[e] == byte_val:
                e += 1
            pad_runs.append({
                "fill": hex(byte_val),
                "off": hex(s),
                "va": hex(base + s),
                "bytes": e - s,
            })
            pos = e

    # Inspect 0x108000..0x122000 (file off 0..0x1A000) to see what A7M4's 0x118000 region holds in A7C2
    slice_118000 = raw[0x10000:0x14000]
    slice_118000_unique = len(set(slice_118000))

    # Locate key strings & literal pool xrefs
    anchors = {}
    for s in (
        b"stl_file_format",
        b"ImageParam_Capture",
        b"Stage_Notify",
        b"Stage_ThmResize",
        b"GetImageSize",
        b"MainEnc",
    ):
        str_hits = []
        p = 0
        while True:
            idx = raw.find(s, p)
            if idx < 0:
                break
            va = base + idx
            # Also locate start of C string
            cs = idx
            while cs > 0 and raw[cs - 1] != 0:
                cs -= 1
            c_va = base + cs
            ce = raw.find(b"\x00", idx)
            full_str = raw[cs : min(ce if ce > 0 else idx + 64, idx + 80)].decode("ascii", "ignore")
            xrefs_exact = find_u32_hits(raw, va, 10)
            xrefs_start = find_u32_hits(raw, c_va, 10) if c_va != va else xrefs_exact
            str_hits.append({
                "off": hex(idx),
                "va": hex(va),
                "cstr_va": hex(c_va),
                "full_str": full_str,
                "u32_refs_to_cstr": [hex(base + x) for x in xrefs_start],
            })
            p = idx + 1
        anchors[s.decode()] = str_hits

    # Search constants 0x60A8, 0xD14, 0x25C, (4608, 3072)
    consts = {
        "u32_0x60A8_hits": [hex(base + x) for x in find_u32_hits(raw, 0x60A8, 20)],
        "u32_0xD14_hits": [hex(base + x) for x in find_u32_hits(raw, 0xD14, 20)],
        "u32_0x25C_hits": [hex(base + x) for x in find_u32_hits(raw, 0x25C, 20)],
        "u16_4608_3072_hits": [hex(base + x) for x in [
            p for p in range(0, len(raw) - 4, 2) if raw[p : p + 4] == struct.pack("<HH", 4608, 3072)
        ][:20]],
    }

    # Disassemble first 16 ARM instructions at entry 0x108000 and around stl_file_format1 xref if any
    entry_disasm = disasm_arm(raw[:64], base, thumb=False, count=16)

    return {
        "bytes": len(raw),
        "load_base": hex(base),
        "end_va": hex(base + len(raw)),
        "head_hex": raw[:64].hex(),
        "entry_disasm": entry_disasm,
        "offset_0x10000_va_0x118000_unique_bytes": slice_118000_unique,
        "offset_0x10000_head_hex": raw[0x10000:0x10040].hex(),
        "padding_runs_ge_4k": sorted(pad_runs, key=lambda x: -x["bytes"])[:25],
        "string_anchors": anchors,
        "constants": consts,
    }


def survey_avcam(av_path: Path) -> dict:
    raw = av_path.read_bytes()
    oril_off = raw.find(b"ORIL")
    oril_dump = None
    segments = []
    if oril_off >= 0:
        oril_dump = raw[oril_off : oril_off + 256].hex()
        # Look for 64-bit VAs starting with 0xffffffc0
        for p in range(oril_off, min(len(raw) - 24, oril_off + 1024), 8):
            val = struct.unpack_from("<Q", raw, p)[0]
            if (val >> 32) == 0xFFFFFFC0:
                w0, w1, w2 = struct.unpack_from("<QQQ", raw, p)
                segments.append({"hdr_off": hex(p), "q0": hex(w0), "q1": hex(w1), "q2": hex(w2)})

    # Search strings
    stl_hits = []
    p = 0
    while True:
        idx = raw.find(b"stl_file_format", p)
        if idx < 0:
            break
        cs = idx
        while cs > 0 and raw[cs - 1] != 0:
            cs -= 1
        ce = raw.find(b"\x00", idx)
        stl_hits.append({
            "off": hex(idx),
            "cstr_off": hex(cs),
            "text": raw[cs : min(ce if ce > 0 else idx + 80, idx + 80)].decode("ascii", "ignore"),
        })
        p = idx + 1

    # Also search for 0x08000000 (THM fill) and (160, 120) u16/u32 and (4608, 3072)
    thm_160_120_u16 = []
    pat16 = struct.pack("<HH", 160, 120)
    p = 0
    while len(thm_160_120_u16) < 20:
        idx = raw.find(pat16, p)
        if idx < 0:
            break
        thm_160_120_u16.append(hex(idx))
        p = idx + 1

    head_disasm = disasm_arm64(raw[:64], 0xFFFFFFC001000000, 16)
    return {
        "bytes": len(raw),
        "head_hex": raw[:64].hex(),
        "head_disasm_at_ffffffc001000000": head_disasm,
        "oril_off": hex(oril_off) if oril_off >= 0 else None,
        "oril_256b_hex": oril_dump,
        "oril_va_candidates": segments[:20],
        "stl_file_format_hits": stl_hits,
        "u16_160_120_hits": thm_160_120_u16,
        "u32_0x08000000_count": raw.count(struct.pack("<I", 0x08000000)),
        "u16_4608_3072_count": raw.count(struct.pack("<HH", 4608, 3072)),
    }


def survey_mpr(mpr_path: Path) -> dict:
    raw = mpr_path.read_bytes()
    info, phdrs, va2off, off2va = elf_summary(mpr_path)
    # Check symbols & strings related to exif / aspect / Still
    syms = []
    with mpr_path.open("rb") as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for sym in sec.iter_symbols():
                    if any(k in sym.name.lower() for k in ("exif", "caminfo", "aspect", "recordstill", "ratio", "jpeg", "mpr")):
                        if sym["st_value"]:
                            syms.append({"name": sym.name, "va": hex(sym["st_value"]), "size": sym["st_size"]})
    exif_strs = []
    for pat in (b"app1_exif", b"_get_caminfo", b"CamMetaInfo", b"Exif", b"RecordStill"):
        p = 0
        hits = []
        while len(hits) < 10:
            idx = raw.find(pat, p)
            if idx < 0:
                break
            va = off2va(idx)
            hits.append({"off": hex(idx), "va": hex(va) if va else None})
            p = idx + 1
        exif_strs.append({"pattern": pat.decode(), "hits": hits})

    # Find A002 / A003 (0xA002, 0xA003) occurrences in RX
    rx_sz = int(info["pt_load"][0]["filesz"], 16)
    rx_bytes = raw[:rx_sz]
    # Look for AArch64 MOVZ Wx, #0xA002 -> imm16=0xA002 shifted by 5 -> (0x52800000 | (0xA002 << 5)) = 0x52940040 | rd
    movz_a002 = []
    for off in range(0, rx_sz - 4, 4):
        insn = struct.unpack_from("<I", rx_bytes, off)[0]
        if (insn & 0xFFE00000) == 0x52800000 and ((insn >> 5) & 0xFFFF) == 0xA002:
            movz_a002.append(hex(off))

    return {
        "elf": info,
        "matching_dynsyms": syms[:40],
        "exif_string_hits": exif_strs,
        "movz_0xa002_hits": movz_a002[:20],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    uxc_dir = args.targets_dir / "uxc"

    print("[1/5] Surveying AP (appFw.so)...")
    ap_res, icon_ids = survey_ap(args.targets_dir / "appFw.so")
    print(f"      AP aspect table VA={ap_res['aspect_table']['va']}, relas={len(ap_res['relas_to_aspect_table'])}, icon_ids={[hex(x) for x in icon_ids]}")

    print("[2/5] Surveying UXC resources...")
    str_en = parse_string_uxc(uxc_dir / "string_english_horizontal.uxc")
    str_cn = parse_string_uxc(uxc_dir / "string_simplifiedchinese_horizontal.uxc")
    str_other_en = []
    for nm in ("string_english.uxc", "string_english_f.uxc", "string_english_g.uxc", "string_english_func_j.uxc", "string_english_vertical.uxc"):
        if (uxc_dir / nm).exists():
            str_other_en.append(parse_string_uxc(uxc_dir / nm))
    all_icon_queries = sorted(set(icon_ids) | {0x02000A69, 0x02000E5F, 0x02000A6A, 0x02000E5E})
    img_uxds = [
        parse_image_uxd(uxc_dir / name, all_icon_queries)
        for name in ("image_00_32_IPSX.uxc", "image_01_32_IPSX.uxc", "image_02_32_IPSX.uxc")
    ]

    print("[3/5] Surveying CP (cpapp-b.bin)...")
    cp_res = survey_cp(args.targets_dir / "cpapp-b.bin")

    print("[4/5] Surveying AVCAM (av-cam.bin)...")
    av_res = survey_avcam(args.targets_dir / "av-cam.bin")

    print("[5/5] Surveying libmpr.so...")
    mpr_res = survey_mpr(args.targets_dir / "libmpr.so")

    report = {
        "ap": ap_res,
        "uxc": {
            "strings_en_h": str_en,
            "strings_cn_h": str_cn,
            "strings_en_variants": str_other_en,
            "images_ipsx": img_uxds,
        },
        "cp": cp_res,
        "avcam": av_res,
        "libmpr": mpr_res,
    }
    out_path = args.output
    with out_path.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, ensure_ascii=False)
        output.write("\n")
    print(f"[OK] Saved complete Phase 1 survey data to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
