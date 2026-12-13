#!/usr/bin/env python3
"""Offline builder for Sony A7C II 2.01 patched appFw.so (Aspect6 unified AP module).

1. Verifies 58 native symbols, 45 hook sites, 158/158 widget factories,
   Leaf 33 relocations, and all existing changes against the official image.
2. Compiles C (with -mgeneral-regs-only) and AArch64 FP/SIMD ASM sources
   using .venv/bin/python -m ziglang cc into an intact-.symtab ELF.
3. Appends two 64 KiB-congruent PT_LOAD segments (PHDR[6] 0x051a8000 RX and
   PHDR[7] 0x051b0000 RW), relocating the 8-entry PHDR table to 0x051a8000
   while leaving existing sections and custom-look spans 100% untouched.
4. Populates aspect_option_table[10][184], updates Leaf 33 + 4 .rela.dyn
   relocations, and patches all 45 B/BL hooks with Capstone verification.
5. Writes aspect6/ap/out/{appFw.so,ap_patch_manifest.json}.
"""
from __future__ import annotations

import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

ASPECT6_LIVE_DEVICE_ENABLED = False

PATCH_DIR = Path(__file__).resolve().parent
AP_DIR = PATCH_DIR.parent
RE_DIR = AP_DIR / "re"
sys.path.insert(0, str(RE_DIR))
import scan_ap_anchors  # noqa: E402

from offline_paths import check_output, write_output  # noqa: E402

WORKSPACE = AP_DIR.parents[1]
SPEC_PATH = WORKSPACE / "aspect6/config/aspect6_spec.json"
LIVE_AP = scan_ap_anchors.LIVE_AP
SRC_DIR = AP_DIR / "src"
LINKER_LD = SRC_DIR / "ap.ld"
ZIG_CACHE_DIR = AP_DIR / ".zig-cache"
OUT_DIR = AP_DIR / "out"
OUT_SO = OUT_DIR / "appFw.so"
OUT_MANIFEST = OUT_DIR / "ap_patch_manifest.json"

ORIG_SIZE = 99960744  # 0x5f547a8
RX_FILE_OFF = 0x5F58000
RX_VA = 0x051A8000
RX_SIZE = 0x8000
CODE_VA = 0x051A8200
RW_FILE_OFF = 0x5F60000
RW_VA = 0x051B0000
RW_FILESZ = 0x1000
RW_MEMSZ = 0x2000
BSS_VA = 0x051B1000
FINAL_SIZE = RW_FILE_OFF + RW_FILESZ  # 0x5f61000 = 100,012,032 (+51,288 B)

C_SOURCES = [
    "state.c",
    "menu.c",
    "preview.c",
    "selection.c",
    "selection_geometry.c",
    "fn_geometry.c",
    "fit.c",
]
ASM_SOURCES = [
    "menu_hooks.S",
    "preview.S",
    "selection.S",
    "fit.S",
    "still_size.S",
]

EXPORTED_SYMBOLS = [
    "aspect_preview_menu_get",
    "aspect_preview_menu_set",
    "aspect_preview_before_apply",
    "aspect_preview_menu_commit",
    "aspect_preview_effective",
    "aspect_ap_completed_selection_read",
    "aspect_preview_publish_select",
    "aspect_preview_bind_first",
    "aspect_preview_bind_second",
    "aspect_preview_rotation_first",
    "aspect_preview_rotation_second",
    "aspect_preview_producer_wrapper",
    "aspect_preview_producer_custom_return",
    "aspect_preview_still_display_gate",
    "aspect_preview_capability_first",
    "aspect_preview_capability_second",
    "aspect_preview_guide_update",
    "aspect_preview_guide_destructor",
    "aspect_selection_create",
    "aspect_selection_refresh",
    "aspect_fn38_create",
    "aspect_fn38_refresh",
    "aspect_fn76_create",
    "aspect_fn76_refresh",
    "aspect_ap_option_register",
    "aspect_ap_option_parent_register",
    "aspect_ap_option_alias_pri_fwd_register",
    "aspect_ap_option_alias_pri_rev_register",
    "aspect_ap_option_alias_fwd_register",
    "aspect_ap_option_alias_rev_register",
    "aspect_ap_option_gate",
    "aspect_ap_list_text_hook",
    "aspect_ap_size_alias",
    "aspect_ap_option_apply",
    "aspect_ap_native_domain",
    "aspect_ap_serializer_hook",
    "aspect_ap_serializer_trace",
    "aspect_review_layout_hook",
    "aspect_native_still_size",
    "aspect_album_scale_hook",
    "aspect_album_final_scale_hook",
    "aspect_album_backdrop_gate_hook",
    "aspect_album_vga_scale_hook",
    "aspect_album_jdec_hook",
    "aspect_playback_layout_hook",
]


def _encode_arm64_branch(src_va: int, dst_va: int, kind: str) -> bytes:
    delta = dst_va - src_va
    if delta % 4 != 0:
        raise ValueError(f"Unaligned branch delta: 0x{src_va:x} -> 0x{dst_va:x}")
    imm26 = delta >> 2
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f"Branch out of +/-128 MiB range: 0x{src_va:x} -> 0x{dst_va:x}")
    base = 0x14000000 if kind == "b" else 0x94000000
    return struct.pack("<I", base | (imm26 & 0x03FFFFFF))


def _compile_ap_elf(
    cache_dir: Path = ZIG_CACHE_DIR, widget_header: Path = scan_ap_anchors.OUT_WIDGET_H,
) -> tuple[bytes, dict[str, int], int]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    elf_path = cache_dir / "ap_aspect6.elf"
    env = {
        **os.environ,
        "ZIG_GLOBAL_CACHE_DIR": str(cache_dir / "global"),
        "ZIG_LOCAL_CACHE_DIR": str(cache_dir / "local"),
        "TMPDIR": str(cache_dir),
    }

    objs: list[str] = []
    common_flags = [
        "-target", "aarch64-freestanding-none",
        "-fno-pic",
        "-g",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-I", str(SRC_DIR),
    ]

    for c_src in C_SOURCES:
        obj = cache_dir / (c_src + ".o")
        # Quoted includes search src/ first. Force the verified, guarded header
        # before preview.c can pick up a development copy from that directory.
        include = []
        if c_src == "preview.c" and widget_header != scan_ap_anchors.OUT_WIDGET_H:
            include = ["-iquote", str(widget_header.parent), "-include", str(widget_header.resolve())]
        cmd = [
            sys.executable, "-m", "ziglang", "cc",
            *common_flags, *include,
            "-mcpu=generic-neon-fp_armv8",
            "-mgeneral-regs-only",
            "-mno-outline-atomics",
            "-mbranch-protection=none",
            "-mstrict-align",
            "-Oz",
            "-Wall", "-Wextra", "-Werror",
            "-ffunction-sections", "-fdata-sections",
            "-c", str(SRC_DIR / c_src),
            "-o", str(obj),
        ]
        subprocess.run(cmd, check=True, env=env)
        objs.append(str(obj))

    for s_src in ASM_SOURCES:
        obj = cache_dir / (s_src + ".o")
        cmd = [
            sys.executable, "-m", "ziglang", "cc",
            *common_flags,
            "-mcpu=generic-neon-fp_armv8",
            "-c", str(SRC_DIR / s_src),
            "-o", str(obj),
        ]
        subprocess.run(cmd, check=True, env=env)
        objs.append(str(obj))

    link_cmd = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-freestanding-none",
        "-nostdlib",
        "-Wl,--build-id=none",
        "-Wl,--gc-sections",
        "-Wl,-e,aspect_preview_menu_get",
        *[f"-Wl,-u,{sym}" for sym in EXPORTED_SYMBOLS],
        f"-Wl,-T,{LINKER_LD}",
        *objs,
        "-o", str(elf_path),
    ]
    subprocess.run(link_cmd, check=True, env=env)

    elf_bytes = elf_path.read_bytes()
    with ELFFile(BytesIO(elf_bytes)) as elf:
        text_sec = elf.get_section_by_name(".text")
        bss_sec = elf.get_section_by_name(".bss")
        symtab = elf.get_section_by_name(".symtab")
        assert text_sec is not None and symtab is not None
        assert text_sec["sh_addr"] == CODE_VA
        payload = text_sec.data()
        assert len(payload) <= (RW_VA - CODE_VA), f".text too big: {len(payload)} B"
        bss_size = bss_sec["sh_size"] if bss_sec is not None else 0
        if bss_sec is not None:
            assert bss_sec["sh_addr"] == BSS_VA
            assert bss_size <= 0x1000

        # Ensure no unexpected non-empty data/got/rela sections exist in payload ELF
        for sec in elf.iter_sections():
            if sec.name in (".data", ".got", ".got.plt", ".rela.dyn", ".rela.text"):
                assert sec["sh_size"] == 0, f"Unexpected section {sec.name} size={sec['sh_size']}"

        syms = {s.name: int(s["st_value"]) for s in symtab.iter_symbols() if s.name}
    for req in EXPORTED_SYMBOLS:
        assert req in syms, f"Missing symbol {req}"
    return payload, syms, bss_size


def _build_option_table(live_bytes: bytes, spec: dict) -> bytes:
    """Build 10 x 184 B aspect_option_table at RW VA 0x051b0000."""
    orig_off = scan_ap_anchors.va2off(0x05993618)
    stride = 184
    table = bytearray(10 * stride)
    # Rows 0..3: copy verbatim from stock aspect_option_table
    table[0 : 4 * stride] = live_bytes[orig_off : orig_off + 4 * stride]
    row0 = bytearray(live_bytes[orig_off : orig_off + stride])

    ratios = spec["aspect_ratios"]
    assert len(ratios) == 6
    for i, ratio in enumerate(ratios):
        alias = int(ratio["alias"])
        str_id = int(ratio["string_id"], 16)
        menu_ico = int(ratio["icon_menu_small_id"], 16)
        fn_norm = int(ratio["icon_fn_normal_id"], 16)
        fn_sel = int(ratio["icon_fn_selected_id"], 16)
        assert alias == 5632 + i

        row = bytearray(row0)
        ratio_id = int(ratio["id"])
        struct.pack_into("<II", row, 0x00, alias, alias)
        struct.pack_into("<I", row, 0x08, str_id)
        struct.pack_into("<I", row, 0x0C, menu_ico)
        struct.pack_into("<II", row, 0x48, fn_norm, fn_sel)
        struct.pack_into("<I", row, 0x60, ratio_id)
        table[(4 + i) * stride : (5 + i) * stride] = row
    return bytes(table)


def build(profile: str = scan_ap_anchors.DEFAULT_PROFILE, baseline_dir: Path | None = None,
          out_dir: Path | None = None) -> dict:
    dest = scan_ap_anchors.output_dir(profile, out_dir)
    output = dest or OUT_DIR
    out_so, out_manifest = output / OUT_SO.name, output / OUT_MANIFEST.name
    check_output(output, directory=True)
    check_output(out_so)
    check_output(out_manifest)
    if ASPECT6_LIVE_DEVICE_ENABLED:
        raise RuntimeError("ASPECT6_LIVE_DEVICE_ENABLED must remain False")

    live_bytes, re_map = scan_ap_anchors.scan_input(True, profile, baseline_dir, dest)
    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    assert len(live_bytes) == ORIG_SIZE
    assert len(re_map["hooks"]) == 45

    if dest is None:
        payload, syms, bss_size = _compile_ap_elf()
    else:
        with TemporaryDirectory(dir=dest, prefix=".zig-") as cache:
            payload, syms, bss_size = _compile_ap_elf(Path(cache), dest / scan_ap_anchors.OUT_WIDGET_H.name)
    option_table_bytes = _build_option_table(live_bytes, spec)
    assert len(option_table_bytes) == 1840

    patched = bytearray(live_bytes)
    patched.extend(bytes(FINAL_SIZE - len(patched)))
    assert len(patched) == FINAL_SIZE

    in_place_allowed: list[tuple[int, int]] = []

    # 1. Write 8-entry PHDR table at RX_FILE_OFF (VA 0x051a8000) & update Elf64_Ehdr
    # Strictly satisfy ELF ABI: all PT_LOAD entries sorted by strictly ascending p_vaddr
    # and 4 KiB page non-overlapping so /lib/ld-2.25.so computes full maplength = 0x098a2000:
    #   [0] 0x00000000..0x051a6cff (orig RX)
    #   [1] 0x051a8000..0x051b0000 (Aspect6 RX, off=0x05f58000, align=0x10000)
    #   [2] 0x051b0000..0x051b2000 (Aspect6 RW+.bss, off=0x05f60000, align=0x10000)
    #   [3] 0x051b7718..0x098a1cd0 (orig RW+.bss, off=0x051a7718, align=0x10000)
    #   [4..7] PT_DYNAMIC, PT_GNU_EH_FRAME, PT_GNU_STACK, PT_GNU_RELRO
    p0 = live_bytes[0x40 : 0x40 + 56]
    p1 = live_bytes[0x40 + 56 : 0x40 + 2 * 56]
    p_rest = live_bytes[0x40 + 2 * 56 : 0x40 + 6 * 56]
    # Elf64_Phdr: <IIQQQQQQ (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align)
    phdr_rx = struct.pack("<IIQQQQQQ", 1, 5, RX_FILE_OFF, RX_VA, RX_VA, RX_SIZE, RX_SIZE, 0x10000)
    phdr_rw = struct.pack("<IIQQQQQQ", 1, 6, RW_FILE_OFF, RW_VA, RW_VA, RW_FILESZ, RW_MEMSZ, 0x10000)
    new_phdr_table = p0 + phdr_rx + phdr_rw + p1 + p_rest
    assert len(new_phdr_table) == 8 * 56
    patched[RX_FILE_OFF : RX_FILE_OFF + 8 * 56] = new_phdr_table
    patched[RX_FILE_OFF + 0x200 : RX_FILE_OFF + 0x200 + len(payload)] = payload
    patched[RW_FILE_OFF : RW_FILE_OFF + len(option_table_bytes)] = option_table_bytes

    # Update Elf64_Ehdr: e_phoff (off 32, Q) and e_phnum (off 56, H)
    struct.pack_into("<Q", patched, 32, RX_FILE_OFF)
    struct.pack_into("<H", patched, 56, 8)
    in_place_allowed.extend([(32, 40), (56, 58)])

    # 2. Update Leaf 33 count (4 -> 10) and 4 .rela.dyn addends + static data qwords
    count_off = scan_ap_anchors.va2off(0x05A5EC7C)
    struct.pack_into("<I", patched, count_off, 10)
    in_place_allowed.append((count_off, count_off + 4))

    rela_updates = [
        ("leaf33_table_ptr", 0x00E35FA8, 0x05A5EC80, RW_VA),
        ("leaf33_get_ptr", 0x00E35FD8, 0x05A5ECA0, syms["aspect_preview_menu_get"]),
        ("leaf33_set_ptr", 0x00E35FF0, 0x05A5ECA8, syms["aspect_preview_menu_set"]),
        ("leaf33_commit_ptr", 0x00E36008, 0x05A5ECB0, syms["aspect_preview_menu_commit"]),
    ]
    rela_records = []
    for name, foff, r_off, new_val in rela_updates:
        old_val = struct.unpack_from("<q", live_bytes, foff + 16)[0]
        struct.pack_into("<q", patched, foff + 16, new_val)
        data_off = scan_ap_anchors.va2off(r_off)
        struct.pack_into("<Q", patched, data_off, new_val)
        in_place_allowed.extend([(foff + 16, foff + 24), (data_off, data_off + 8)])
        rela_records.append({
            "name": name,
            "rela_file_off": hex(foff),
            "data_file_off": hex(data_off),
            "old_val": hex(old_val),
            "new_val": hex(new_val),
        })

    # 3. Patch all 45 hook sites & verify with Capstone decode-back
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    hook_records = []
    for h in re_map["hooks"]:
        va = int(h["va"], 16)
        sym = h["target_symbol"]
        kind = h["branch_kind"]
        dst_va = syms[sym]
        assert live_bytes[va : va + 4].hex() == h["before_hex"]
        b_bytes = _encode_arm64_branch(va, dst_va, kind)
        ins = next(md.disasm(b_bytes, va))
        assert ins.mnemonic == kind and ins.op_str == f"#{hex(dst_va)}", (
            f"{h['id']}: decoded {ins.mnemonic} {ins.op_str} != {kind} #{hex(dst_va)}"
        )
        patched[va : va + 4] = b_bytes
        in_place_allowed.append((va, va + 4))
        hook_records.append({
            "id": h["id"],
            "va": hex(va),
            "before_hex": h["before_hex"],
            "patched_hex": b_bytes.hex(),
            "patched_insn": f"{ins.mnemonic} {ins.op_str}",
            "target_symbol": sym,
            "target_va": hex(dst_va),
        })

    patched_bytes = bytes(patched)

    # 4. In-place diff audit, ELF structural validation, and custom-look preservation
    cursor = diff_count = 0
    for lo, hi in sorted(in_place_allowed):
        assert cursor <= lo < hi <= ORIG_SIZE
        assert live_bytes[cursor:lo] == patched_bytes[cursor:lo], f"Unexpected write before {lo:#x}"
        diff_count += sum(a != b for a, b in zip(live_bytes[lo:hi], patched_bytes[lo:hi]))
        cursor = hi
    assert live_bytes[cursor:] == patched_bytes[cursor:ORIG_SIZE]
    assert 0 < diff_count < 1024

    for sp in re_map["custom_look_preservation"]["spans"]:
        ss = int(sp["off_start"], 16)
        se = int(sp["off_end"], 16)
        assert all(se <= lo or hi <= ss for lo, hi in in_place_allowed), "AP patch overlaps existing span"
        assert patched_bytes[ss:se] == live_bytes[ss:se], f"Custom-look span {ss:#x}..{se:#x} altered!"

    with ELFFile(BytesIO(patched_bytes)) as elf:
        assert elf.header["e_phnum"] == 8
        assert elf.header["e_phoff"] == RX_FILE_OFF
        assert elf.header["e_shnum"] == 27
        segs = list(elf.iter_segments())
        assert len(segs) == 8
        load_segs = [segs[i].header for i in range(4)]
        assert all(s["p_type"] == "PT_LOAD" for s in load_segs)
        assert [segs[i].header["p_type"] for i in range(4, 8)] == [
            "PT_DYNAMIC",
            "PT_GNU_EH_FRAME",
            "PT_GNU_STACK",
            "PT_GNU_RELRO",
        ]
        for k, s in enumerate(load_segs):
            assert (s["p_vaddr"] % s["p_align"]) == (s["p_offset"] % s["p_align"])
            if k + 1 < len(load_segs):
                nxt = load_segs[k + 1]
                assert s["p_vaddr"] < nxt["p_vaddr"], f"PT_LOAD[{k}] not ascending vs PT_LOAD[{k+1}]"
                page_end = (s["p_vaddr"] + s["p_memsz"] + 0xFFF) & ~0xFFF
                next_page = nxt["p_vaddr"] & ~0xFFF
                assert page_end <= next_page, f"PT_LOAD[{k}] page-overlaps PT_LOAD[{k+1}]"
        assert load_segs[1]["p_vaddr"] == RX_VA
        assert load_segs[2]["p_vaddr"] == RW_VA
        assert load_segs[3]["p_vaddr"] + load_segs[3]["p_memsz"] == 0x098A1CD0

    output.mkdir(parents=True, exist_ok=True)
    write_output(out_so, patched_bytes)
    out_sha = hashlib.sha256(patched_bytes).hexdigest()

    manifest = {
        "schema": "a7c2_ap_patch_manifest_v1",
        "live_device_enabled": False,
        "input_binary": {
            "path": re_map["binary"]["path"],
            "size": ORIG_SIZE,
            "sha256": re_map["binary"]["sha256"],
        },
        "output_binary": {
            "path": out_so.name,
            "size": len(patched_bytes),
            "size_delta": len(patched_bytes) - ORIG_SIZE,
            "sha256": out_sha,
            "in_place_diff_bytes": diff_count,
            "payload_text_bytes": len(payload),
            "bss_bytes": bss_size,
        },
        "segments": {
            "phdr1_rx": {"off": hex(RX_FILE_OFF), "va": hex(RX_VA), "size": RX_SIZE, "code_va": hex(CODE_VA)},
            "phdr2_rw": {"off": hex(RW_FILE_OFF), "va": hex(RW_VA), "filesz": RW_FILESZ, "memsz": RW_MEMSZ, "bss_va": hex(BSS_VA)},
            "pt_load_allocend": hex(0x098A1CD0),
        },
        "custom_look_preservation": {
            "spans_checked": len(re_map["custom_look_preservation"]["spans"]),
            "all_spans_byte_identical": True,
        },
        "leaf33_updates": rela_records,
        "hooks": hook_records,
        "symbols": {k: hex(v) for k, v in sorted(syms.items()) if k.startswith("aspect_")},
    }
    if dest is not None or baseline_dir is not None:
        manifest["profile"] = profile
    write_output(out_manifest, json.dumps(manifest, indent=2) + "\n")
    print(
        f"[OK] Built {out_so} (size={len(patched_bytes)} B, delta=+{len(patched_bytes) - ORIG_SIZE} B, "
        f"in_place_diff={diff_count} B, text={len(payload)} B, bss={bss_size} B, "
        f"{len(manifest['hooks'])} hooks, {len(re_map['custom_look_preservation']['spans'])} spans preserved, sha256={out_sha})"
    )
    return manifest


def main(profile: str = scan_ap_anchors.DEFAULT_PROFILE, baseline_dir: Path | None = None,
         out_dir: Path | None = None) -> int:
    build(profile, baseline_dir, out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(**scan_ap_anchors.cli_args(__doc__)))
