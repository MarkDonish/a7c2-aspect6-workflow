#!/usr/bin/env python3
"""Phase 1 finishing probe: libmpr symbols/room, string bank 5 slots, AP size tables,
CP ImageParam_Capture pool, AVCAM context, and ext2/WBI2/bootin anti-brick audit.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
from capstone import (
    Cs,
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_THUMB,
)
from elftools.elf.elffile import ELFFile


def dis64(buf: bytes, va: int, count: int = 32) -> list[str]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    return [f"0x{i.address:x}: {i.mnemonic} {i.op_str}".rstrip() for _, i in zip(range(count), md.disasm(buf, va))]


def dis_thumb(buf: bytes, va: int, count: int = 48) -> list[str]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    return [f"0x{i.address:x}: {i.mnemonic} {i.op_str}".rstrip() for _, i in zip(range(count), md.disasm(buf, va))]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets-dir", type=Path, required=True)
    parser.add_argument("--partition-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fl23-source", type=Path, help="Optional local historical comparison source")
    args = parser.parse_args()
    uxc_dir = args.targets_dir / "uxc"
    out: dict = {}

    # 1. libmpr.so exact .dynsym symbols & RX->RW gap check
    mpr_path = args.targets_dir / "libmpr.so"
    mpr_raw = mpr_path.read_bytes()
    mpr_syms = []
    with mpr_path.open("rb") as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for sym in sec.iter_symbols():
                    low = sym.name.lower()
                    if any(k in low for k in ("app1_exif", "get_caminfo", "camm", "recordstill", "exif", "aspect")):
                        mpr_syms.append({
                            "name": sym.name,
                            "va": hex(sym["st_value"]),
                            "size": sym["st_size"],
                            "type": sym["st_info"]["type"],
                        })
    gap = mpr_raw[0x2e4534:0x2e53a8]
    gap_zeros = sum(1 for b in gap if b == 0)
    # Also disassemble _get_caminfo or app1_exif symbols with va != 0
    mpr_disasm = {}
    for s in mpr_syms:
        va = int(s["va"], 16)
        if 0 < va < 0x2e4534 and any(k in s["name"] for k in ("get_caminfo", "app1_exif", "RecordStill")):
            if len(mpr_disasm) < 8:
                mpr_disasm[f"{s['name']} ({s['va']})"] = dis64(mpr_raw[va : va + 128], va, 32)
    out["libmpr"] = {
        "matching_symbols": mpr_syms,
        "rx_to_rw_gap_start": "0x2e4534",
        "rx_to_rw_gap_end": "0x2e53a8",
        "rx_to_rw_gap_total_bytes": len(gap),
        "rx_to_rw_gap_zero_bytes": gap_zeros,
        "rx_to_rw_gap_all_zero": gap_zeros == len(gap),
        "rx_to_rw_gap_head_hex": gap[:32].hex(),
        "disasm": mpr_disasm,
    }
    print(f"[OK] libmpr: {len(mpr_syms)} matching syms, gap=0x{len(gap):x} B (all_zero={gap_zeros == len(gap)})")

    # 2. String bank 5 empty slots intersection + image_00_32_IPSX tail check
    str_files = [
        "string_english_horizontal.uxc",
        "string_english_vertical.uxc",
        "string_simplifiedchinese_horizontal.uxc",
        "string_simplifiedchinese_vertical.uxc",
    ]
    free_sets = []
    str_meta = {}
    for fn in str_files:
        raw = (uxc_dir / fn).read_bytes()
        bank_word = struct.unpack_from("<H", raw, 10)[0]
        count = struct.unpack_from("<I", raw, 12)[0] // 0x1001
        id_base_runtime = 0x02000000 + (bank_word << 13)
        indices = struct.unpack_from(f"<{count}H", raw, 16)
        free_ids = {id_base_runtime + i for i, w in enumerate(indices) if w == 0xFFFF}
        free_sets.append(free_ids)
        str_meta[fn] = {"bytes": len(raw), "count": count, "free": len(free_ids), "max_runtime_id": hex(id_base_runtime + count - 1)}
    common_free = sorted(set.intersection(*free_sets))
    # Also find contiguous runs >= 6 in common_free!
    runs = []
    if common_free:
        s = prev = common_free[0]
        for x in common_free[1:]:
            if x == prev + 1:
                prev = x
            else:
                if prev - s + 1 >= 6:
                    runs.append({"start": hex(s), "end": hex(prev), "len": prev - s + 1})
                s = prev = x
        if prev - s + 1 >= 6:
            runs.append({"start": hex(s), "end": hex(prev), "len": prev - s + 1})

    uxd = (uxc_dir / "image_00_32_IPSX.uxc").read_bytes()
    uxd_tail = uxd[0x97d2ef:]
    out["uxc_bank5_and_image_tail"] = {
        "files": str_meta,
        "common_free_count": len(common_free),
        "common_free_first_20": [hex(x) for x in common_free[:20]],
        "common_free_last_20": [hex(x) for x in common_free[-20:]],
        "contiguous_runs_ge_6": runs,
        "image_00_32_tail_after_0x97d2ef_bytes": len(uxd_tail),
        "image_00_32_tail_hex_head": uxd_tail[:64].hex(),
    }
    print(f"[OK] Bank 5 common free slots: {len(common_free)}, contiguous >=6 runs: {len(runs)}")

    # 3. AP remaining anchors
    ap = (args.targets_dir / "appFw.so").read_bytes()
    def off2va_ap(off: int) -> int:
        return off if off < 0x51a6cff else off + 0x10000
    def va2off_ap(va: int) -> int:
        return va if va < 0x51a6cff else va - 0x10000

    # 3a. Parent table around 0x3dd2d50
    pt_off = 0x3dd2d50
    parent_ctx = [list(struct.unpack_from("<2I", ap, pt_off + i * 8)) for i in range(-4, 12)]

    # 3b. Leaf descriptor around 0x5a5ec10 (check -0x40..+0x90)
    leaf_base_va = 0x5a5ec10
    leaf_base_off = va2off_ap(leaf_base_va)
    leaf_dump = {f"+0x{d:02x}": hex(struct.unpack_from("<I", ap, leaf_base_off + d)[0]) for d in range(-0x20, 0xD0, 4)}

    # 3c. Screen refs (0x51f58f0, 0x58d1488, etc.)
    scr_ctx = {}
    for lbl, r_va in (
        ("scr7036_0009_51f58f0", 0x51f58f0),
        ("scr7036_0009_58d1488", 0x58d1488),
        ("scr0135_0001_51f5860", 0x51f5860),
        ("scr0135_0001_58d1368", 0x58d1368),
        ("scr0135_0002_51f5868", 0x51f5868),
        ("scr0135_0002_58d1378", 0x58d1378),
        ("PRM_setting_aspect_ratio_58001f0", 0x58001f0),
    ):
        ro = va2off_ap(r_va)
        scr_ctx[lbl] = {
            "va": hex(r_va),
            "off": hex(ro),
            "u32_window_minus16_to_plus32": [hex(x) for x in struct.unpack_from("<12I", ap, ro - 16)],
        }

    # 3d. AP (4672, 4672) u32 hits + surrounding 128 bytes!
    pat_4672_4672 = struct.pack("<II", 4672, 4672)
    hits_4672 = []
    p = 0
    while True:
        idx = ap.find(pat_4672_4672, p)
        if idx < 0:
            break
        hits_4672.append({
            "off": hex(idx),
            "va": hex(off2va_ap(idx)),
            "u32_minus64_to_plus64": list(struct.unpack_from("<32I", ap, max(0, idx - 64))),
        })
        p = idx + 4

    # 3e. Disassemble 0x2e06cc0, 0x2e068cc, 0x2866064, 0x2866078
    model_dis = {}
    for nm, va in (("model_lock_or_guard_2e06cc0", 0x2e06cc0), ("model_unlock_2e068cc", 0x2e068cc), ("still_aspect_ptr_2866064", 0x2866064), ("other_2866078", 0x2866078)):
        model_dis[nm] = dis64(ap[va : va + 64], va, 16)

    out["ap_finish"] = {
        "parent_table_ctx_around_0x3dd2d50": parent_ctx,
        "leaf_0x5a5ec10_u32": leaf_dump,
        "screen_and_prm_reloc_contexts": scr_ctx,
        "hits_4672_4672": hits_4672,
        "model_getters_disasm": model_dis,
    }
    print(f"[OK] AP: (4672,4672) hits={len(hits_4672)}")

    # 4. CP ImageParam_Capture pool & FL23 existing patch addresses
    cp = (args.targets_dir / "cpapp-b.bin").read_bytes()
    cp_base = 0x108000
    # ImageParam_Capture: Create is at off 0x36bbe4 (va 0x473bdd)
    # Disassemble Thumb code from off 0x36ba60 to 0x36bbe0 (va 0x473a60..0x473be0)
    ipc_dis = dis_thumb(cp[0x36ba80:0x36bbe0], cp_base + 0x36ba80, 96)

    # Check FL23 research CP patch addresses
    fl23_cp_info = []
    reference_files = (
        sorted(path for path in args.fl23_source.rglob("*") if path.suffix in {".py", ".json", ".c"})
        if args.fl23_source is not None else []
    )
    for p in reference_files:
        txt = p.read_text(errors="ignore")
        if "cpapp" in txt.lower() or "0x11" in txt or "0x108000" in txt:
            lines = [ln.strip() for ln in txt.splitlines() if any(k in ln for k in ("0x11", "0x12", "0x108", "cpapp", "payload", "table", "patch"))]
            if lines:
                fl23_cp_info.append({"file": str(p.relative_to(args.fl23_source)), "sample_lines": lines[:12]})

    out["cp_finish"] = {
        "imageparam_capture_create_code_0x473a80": ipc_dis,
        "fl23_existing_cp_references": fl23_cp_info[:10],
    }

    # 5. AVCAM context around 0xffffffc0011f30fc (off 0x1f30fc)
    av = (args.targets_dir / "av-cam.bin").read_bytes()
    av_base = 0xFFFFFFC001000000
    av_ctx = dis64(av[0x1f2f00:0x1f3380], av_base + 0x1f2f00, 180)
    # Also find ADRP+ADD xrefs to 0x3f148a (u16 160, 120) or check bytes around 0x3f148a
    av_160_120_ctx = [hex(x) for x in struct.unpack_from("<16I", av, 0x3f148a - 18)]
    out["avcam_finish"] = {
        "disasm_around_stl_file_format1_0x1f2f00_to_0x1f3380": av_ctx,
        "u32_around_0x3f148a": av_160_120_ctx,
    }

    # 6. Anti-brick boot-chain measurements: ext2 free space (nflasha15, nflasha7) + nflasha5 WBI2 header + bootin/sen info
    ext2_stats = {}
    for pname in ("nflasha7", "nflasha15"):
        with (args.partition_dir / pname).open("rb") as pf:
            pf.seek(1024)
            sb = pf.read(1024)
            inodes_cnt, blocks_cnt, r_blocks_cnt, free_blks, free_inos, first_blk, log_bs = struct.unpack_from("<7I", sb, 0)
            bsize = 1024 << log_bs
            ext2_stats[pname] = {
                "file_bytes": (args.partition_dir / pname).stat().st_size,
                "block_size": bsize,
                "blocks_count": blocks_cnt,
                "free_blocks_count": free_blks,
                "free_bytes": free_blks * bsize,
                "free_mib": round(free_blks * bsize / (1024 * 1024), 2),
                "inodes_count": inodes_cnt,
                "free_inodes_count": free_inos,
            }

    with (args.partition_dir / "nflasha5").open("rb") as f5:
        wbi_head = f5.read(128)

    # Check bootin.elf and sen.elf sizes & strings in nflasha15 using Ext2Reader
    from extract_targets import Ext2Reader
    boot_bins = {}
    with Ext2Reader(args.partition_dir / "nflasha15") as ext15:
        w15 = ext15.walk()
        for gp in ("/bin/bootin.elf", "/bin/sen.elf", "/bin/im.elf", "/lib/libsencore.so", "/lib/libupdaterufp.so"):
            if gp in w15:
                boot_bins[gp] = {"size": w15[gp]["size"], "type": w15[gp]["type"]}
        # Extract bootin.elf strings related to dmode / preload / appFw / im.elf
        if "/bin/bootin.elf" in w15:
            bootin_bytes = ext15.read_file_bytes(ext15.read_inode(w15["/bin/bootin.elf"]["ino"]))
            import re as _re
            strs = [m.group(0).decode("ascii", "ignore") for m in _re.finditer(rb"[\x20-\x7e]{4,}", bootin_bytes)]
            boot_bins["bootin_interesting_strings"] = [
                s for s in strs if any(k in s.lower() for k in ("dmode", "preload", "im.elf", "appfw", "setting", "sen", "error", "console", "liro", "cp"))
            ][:60]

    out["boot_and_antibrick"] = {
        "ext2_space": ext2_stats,
        "nflasha5_wbi_head_hex": wbi_head.hex(),
        "nflasha5_wbi_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in wbi_head),
        "nflasha15_boot_binaries": boot_bins,
    }
    print(f"[OK] ext2 free: nflasha7={ext2_stats['nflasha7']['free_mib']} MiB, nflasha15={ext2_stats['nflasha15']['free_mib']} MiB")

    out_path = args.output
    with out_path.open("x", encoding="utf-8") as output:
        json.dump(out, output, indent=2, ensure_ascii=False)
        output.write("\n")
    print(f"[OK] Saved {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
