#!/usr/bin/env python3
"""Offline builder for Sony A7C II 2.01 patched cpapp-b.bin (Aspect6 14 Thumb-2 hooks).

1. Validates the selected baseline with scan_cp_anchors.py.
2. Compiles C & Thumb-2/ARM sources using .venv/bin/python -m ziglang cc
   (-target thumb-freestanding-eabi -mcpu=cortex_r7 -mthumb -mfloat-abi=soft -Os).
3. Verifies .text+.rodata fits inside [0x0011b800, 0x0011ce00) and .bss fits
   inside [0x0011d000, 0x0011d400), both 100% all-zero in live baseline.
4. Applies the BOOT mapping wrapper and 14 Thumb-2 BL hooks.
5. Verifies all pre-existing diff spans vs extracted/targets/cpapp-b.bin remain
   100% byte-for-byte intact, asserts size == 18,090,880 B (+0 B) and
   diff_bytes < 8192, and writes aspect6/cp/out/{cpapp-b.bin,cp_patch_manifest.json}.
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

from capstone import (
    CS_ARCH_ARM,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_THUMB,
    Cs,
)
from elftools.elf.elffile import ELFFile

CP_DIR = Path(__file__).resolve().parents[1]
RE_DIR = CP_DIR / "re"
sys.path.insert(0, str(RE_DIR))
import scan_cp_anchors  # noqa: E402

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

from offline_paths import check_output, write_output  # noqa: E402

WORKSPACE = CP_DIR.parents[1]
SPEC_PATH = WORKSPACE / "aspect6/config/aspect6_spec.json"
LIVE_CP = scan_cp_anchors.LIVE_CP
ORIG_CP = scan_cp_anchors.ORIG_CP
RE_MAP_JSON = RE_DIR / "cp_a7c2_201_map.json"
SRC_DIR = CP_DIR / "src"
LINKER_LD = SRC_DIR / "cp.ld"
ZIG_CACHE_DIR = CP_DIR / ".zig-cache"
OUT_DIR = CP_DIR / "out"
OUT_BIN = OUT_DIR / "cpapp-b.bin"
OUT_MANIFEST = OUT_DIR / "cp_patch_manifest.json"

BASE_VA = 0x00108000
EXPECTED_SIZE = 18090880
EXPECTED_SHA256 = "3b2454be230f7b155a986651336c628de7d3172dddf6b7bbcd7da064d6f2600b"

TEXT_CAVE_START = 0x0011B800
TEXT_CAVE_LIMIT = 0x0011CE00
BSS_CAVE_START = 0x0011D000
BSS_CAVE_LIMIT = 0x0011D400
BOOT_WRAPPER_START = 0x00C2F3E0
BOOT_WRAPPER_LIMIT = 0x00C2F490

C_SOURCES = [
    SRC_DIR / "crop_core.c",
    SRC_DIR / "cp_selector.c",
    SRC_DIR / "cp_capture_latch.c",
    SRC_DIR / "prereview.c",
]
ASM_THUMB_SOURCES = [
    SRC_DIR / "cp_selector_wrapper.S",
    SRC_DIR / "cp_crop_wrappers.S",
    SRC_DIR / "prereview.S",
]
ASM_ARM_SOURCES = [
    SRC_DIR / "cp_boot_map.S",
]

HOOK_SPECS = [
    ("01_cp_select", 0x003561EA, "c5f8e010", "aspect_cp_select_hook"),
    ("02_freeze_copy", 0x00B0E0B6, "10f7aae2", "aspect_freeze_copy"),
    ("03_capture_copy", 0x00B0C468, "65f520f0", "aspect_capture_copy"),
    ("04_capture_clone_copy", 0x00B0C99E, "11f736e6", "aspect_capture_clone_copy"),
    ("05_jpeg_main", 0x0048DA90, "90f1bced", "aspect_jpeg_copy_hook"),
    ("06_jpeg_scn", 0x0048CF2E, "91f16eeb", "aspect_jpeg_copy_hook"),
    ("07_thm_clear", 0x00488570, "96f1c6eb", "aspect_thumbnail_clear_hook"),
    ("08_notify_primary", 0x004979E8, "10f084fc", "aspect_notify_primary_hook"),
    ("09_notify_secondary", 0x00497A32, "10f05ffc", "aspect_notify_secondary_hook"),
    ("10_heif_packet", 0x00497ABE, "86f1c6ee", "aspect_heif_packet_hook"),
    ("11_notify_release", 0x00497C2C, "45f62435", "aspect_notify_release_hook"),
    ("13_pool_reset", 0x0047964C, "00220260", "aspect_pool_reset_hook"),
    ("14_prerev_1005", 0x0049774A, "19f095f9", "aspect_prereview_formatter"),
    ("15_prerev_1012", 0x004981A6, "18f067fc", "aspect_prereview_formatter"),
]

STOCK_RW_GUARD_SITES = [
    ("mmu_stock_rw_1", 0x00610B2C, "0c50a0e3"),
    ("mmu_stock_rw_2", 0x00612E50, "0c30a0e3"),
]
BOOT_MAP_HOOK_VA = 0x00610B44
BOOT_MAP_HOOK_PREIMAGE = "342700eb"


def encode_arm_bl(src_va: int, dst_va: int) -> bytes:
    offset = dst_va - (src_va + 8)
    assert offset % 4 == 0, f"Unaligned ARM BL delta: {offset}"
    imm24 = offset >> 2
    assert -(1 << 23) <= imm24 < (1 << 23), f"ARM BL out of +/-32 MiB range: {hex(offset)}"
    return struct.pack("<I", 0xEB000000 | (imm24 & 0x00FFFFFF))


def encode_thumb_bl(src_va: int, dst_va: int) -> bytes:
    dst_even = dst_va & ~1
    offset = dst_even - (src_va + 4)
    assert offset % 2 == 0, f"Unaligned Thumb BL delta: {offset}"
    assert -(1 << 24) <= offset < (1 << 24), f"Thumb BL out of +/-16 MiB range: {hex(offset)}"
    s = 1 if offset < 0 else 0
    u = offset & 0x1FFFFFF
    i1 = (u >> 23) & 1
    i2 = (u >> 22) & 1
    j1 = 1 ^ (i1 ^ s)
    j2 = 1 ^ (i2 ^ s)
    imm10 = (u >> 12) & 0x3FF
    imm11 = (u >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def compile_cp_payload(cache_dir: Path = ZIG_CACHE_DIR) -> tuple[bytes, bytes, int, dict[str, int]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    elf_out = cache_dir / "cp_aspect6.elf"
    env = os.environ.copy()
    env["ZIG_GLOBAL_CACHE_DIR"] = str(cache_dir)
    env["ZIG_LOCAL_CACHE_DIR"] = str(cache_dir)
    env["TMPDIR"] = str(cache_dir)

    entry_syms = sorted(
        {h[3] for h in HOOK_SPECS}
        | {"aspect_cp_select", "aspect_call_memcpy", "aspect_call_heif_memcpy", "aspect_call_bzero", "cp_boot_map_wrapper"}
    )
    keep_flags = [f"-Wl,-u,{sym}" for sym in entry_syms]

    common_flags = [
        "-target", "thumb-freestanding-eabi",
        "-mcpu=cortex_r7",
        "-mfloat-abi=soft",
        "-Os", "-g", "-std=c11",
        "-Wall", "-Wextra", "-Werror",
        "-ffreestanding", "-fno-builtin",
        "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-ffunction-sections", "-fdata-sections",
    ]
    objs: list[str] = []
    for src in [*C_SOURCES, *ASM_THUMB_SOURCES]:
        obj = cache_dir / f"{src.name}.o"
        subprocess.run([sys.executable, "-m", "ziglang", "cc", *common_flags, "-mthumb", "-c", str(src), "-o", str(obj)], cwd=str(CP_DIR), env=env, check=True)
        objs.append(str(obj))
    for src in ASM_ARM_SOURCES:
        obj = cache_dir / f"{src.name}.o"
        subprocess.run([sys.executable, "-m", "ziglang", "cc", *common_flags, "-marm", "-c", str(src), "-o", str(obj)], cwd=str(CP_DIR), env=env, check=True)
        objs.append(str(obj))

    link_cmd = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "thumb-freestanding-eabi",
        "-mcpu=cortex_r7", "-mfloat-abi=soft", "-nostdlib",
        "-Wl,--build-id=none", "-Wl,--gc-sections",
        f"-Wl,-T,{LINKER_LD}", "-Wl,-e,aspect_cp_select",
        *keep_flags, "-o", str(elf_out), *objs,
    ]
    subprocess.run(link_cmd, cwd=str(CP_DIR), env=env, check=True)

    elf_bytes = elf_out.read_bytes()
    elf = ELFFile(BytesIO(elf_bytes))

    text_sec = elf.get_section_by_name(".text")
    assert text_sec is not None, "Missing .text section in cp_aspect6.elf"
    assert text_sec["sh_addr"] == TEXT_CAVE_START
    payload = text_sec.data()
    assert 0 < len(payload) <= (TEXT_CAVE_LIMIT - TEXT_CAVE_START), (
        f"CP payload {len(payload)} B overflows [0x11b800, 0x11ce00)"
    )

    bw_sec = elf.get_section_by_name(".boot_wrapper")
    assert bw_sec is not None, "Missing .boot_wrapper section in cp_aspect6.elf"
    assert bw_sec["sh_addr"] == BOOT_WRAPPER_START
    boot_wrapper = bw_sec.data()
    assert 0 < len(boot_wrapper) <= (BOOT_WRAPPER_LIMIT - BOOT_WRAPPER_START), (
        f"CP boot_wrapper {len(boot_wrapper)} B overflows [0x00c2f3e0, 0x00c2f490)"
    )

    for sec in elf.iter_sections():
        if sec.name in (".data", ".tdata", ".rodata") and sec["sh_size"] > 0:
            raise AssertionError(f"Unexpected unmerged section {sec.name} ({sec['sh_size']} B)")
        if sec["sh_type"] == "SHT_PROGBITS" and (sec["sh_flags"] & 2) and sec.name not in (".text", ".boot_wrapper") and sec["sh_size"] > 0:
            raise AssertionError(f"Unexpected SHF_ALLOC PROGBITS section {sec.name}")

    bss_sec = elf.get_section_by_name(".bss")
    bss_size = int(bss_sec["sh_size"]) if bss_sec is not None else 0
    if bss_sec is not None and bss_size > 0:
        assert bss_sec["sh_addr"] == BSS_CAVE_START
        assert bss_sec["sh_addr"] + bss_size <= BSS_CAVE_LIMIT

    symtab = elf.get_section_by_name(".symtab")
    assert symtab is not None, "Missing .symtab"
    syms = {s.name: int(s["st_value"]) for s in symtab.iter_symbols() if s.name}
    assert "cp_boot_map_wrapper" in syms
    assert BOOT_WRAPPER_START <= syms["cp_boot_map_wrapper"] < BOOT_WRAPPER_START + len(boot_wrapper)
    for _, _, _, sym in HOOK_SPECS:
        assert sym in syms, f"Missing hook symbol {sym}"
        assert TEXT_CAVE_START <= (syms[sym] & ~1) < TEXT_CAVE_START + len(payload)

    return payload, boot_wrapper, bss_size, syms


def build(profile: str = scan_cp_anchors.DEFAULT_PROFILE, baseline_dir: Path | None = None,
          out_dir: Path | None = None) -> dict:
    dest = scan_cp_anchors.output_dir(profile, out_dir)
    output = dest or OUT_DIR
    out_bin, out_manifest = output / OUT_BIN.name, output / OUT_MANIFEST.name
    check_output(output, directory=True)
    check_output(out_bin)
    check_output(out_manifest)
    live_bytes, re_map = scan_cp_anchors.scan_input(True, profile, baseline_dir, dest)
    assert len(re_map["hooks"]) == len(HOOK_SPECS)
    assert len(live_bytes) == EXPECTED_SIZE

    if dest is None:
        payload, boot_wrapper, bss_size, syms = compile_cp_payload()
    else:
        with TemporaryDirectory(dir=dest, prefix=".zig-") as cache:
            payload, boot_wrapper, bss_size, syms = compile_cp_payload(Path(cache).resolve())
    md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md_thm = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)

    text_off = TEXT_CAVE_START - BASE_VA
    bss_off = BSS_CAVE_START - BASE_VA
    bw_off = BOOT_WRAPPER_START - BASE_VA
    assert not any(live_bytes[text_off : text_off + len(payload)]), ".text cave not zero"
    assert not any(live_bytes[bss_off : BSS_CAVE_LIMIT - BASE_VA]), ".bss cave not zero"
    assert not any(live_bytes[bw_off : bw_off + len(boot_wrapper)]), ".boot_wrapper cave not zero"

    patched = bytearray(live_bytes)
    patched[text_off : text_off + len(payload)] = payload
    patched[bw_off : bw_off + len(boot_wrapper)] = boot_wrapper
    allowed_ranges = [
        (text_off, text_off + len(payload)),
        (bw_off, bw_off + len(boot_wrapper)),
    ]

    for sid, sva, orig_hex in STOCK_RW_GUARD_SITES:
        soff = sva - BASE_VA
        assert live_bytes[soff : soff + 4].hex() == orig_hex, f"{sid} stock mismatch"

    bm_off = BOOT_MAP_HOOK_VA - BASE_VA
    assert live_bytes[bm_off : bm_off + 4].hex() == BOOT_MAP_HOOK_PREIMAGE
    before_bm = list(md_arm.disasm(live_bytes[bm_off : bm_off + 4], BOOT_MAP_HOOK_VA))[0]
    bw_va = syms["cp_boot_map_wrapper"]
    bm_bl = encode_arm_bl(BOOT_MAP_HOOK_VA, bw_va)
    after_bm = list(md_arm.disasm(bm_bl, BOOT_MAP_HOOK_VA))[0]
    assert after_bm.mnemonic == "bl" and after_bm.op_str == f"#{hex(bw_va)}"
    patched[bm_off : bm_off + 4] = bm_bl
    allowed_ranges.append((bm_off, bm_off + 4))
    mmu_records = [{
        "id": "mmu_boot_wx_wrapper",
        "va": hex(BOOT_MAP_HOOK_VA),
        "off": hex(bm_off),
        "before_hex": BOOT_MAP_HOOK_PREIMAGE,
        "after_hex": bm_bl.hex(),
        "before_insn": f"{before_bm.mnemonic} {before_bm.op_str}",
        "after_insn": f"{after_bm.mnemonic} {after_bm.op_str}",
        "boot_wrapper_va": hex(bw_va),
        "boot_wrapper_bytes": len(boot_wrapper),
    }]

    hook_records = []
    for hid, va, pre_hex, sym in HOOK_SPECS:
        off = va - BASE_VA
        assert live_bytes[off : off + 4].hex() == pre_hex, f"{hid} preimage mismatch"
        dst_va = syms[sym]
        dst_even = dst_va & ~1
        bl_bytes = encode_thumb_bl(va, dst_va)
        insns = list(md_thm.disasm(bl_bytes, va))
        assert len(insns) == 1 and insns[0].mnemonic in ("bl", "bl.w"), f"{hid}: {insns}"
        assert insns[0].op_str == f"#{hex(dst_even)}", f"{hid}: {insns[0].op_str} != #{hex(dst_even)}"
        patched[off : off + 4] = bl_bytes
        allowed_ranges.append((off, off + 4))
        hook_records.append({
            "id": hid,
            "va": hex(va),
            "off": hex(off),
            "before_hex": pre_hex,
            "patched_hex": bl_bytes.hex(),
            "patched_insn": f"{insns[0].mnemonic} {insns[0].op_str}",
            "target_symbol": sym,
            "target_va": hex(dst_even),
        })

    patched_bytes = bytes(patched)
    assert len(patched_bytes) == EXPECTED_SIZE

    diff_offsets = [i for i in range(EXPECTED_SIZE) if live_bytes[i] != patched_bytes[i]]
    for off in diff_offsets:
        assert any(lo <= off < hi for lo, hi in allowed_ranges), f"Unexpected write at {hex(off)}"
    diff_count = len(diff_offsets)
    assert 0 < diff_count < 8192, f"Diff byte count {diff_count} exceeds 8192 B budget"

    # Assert 100% of custom-look diff spans vs extracted/targets/cpapp-b.bin are preserved byte-for-byte
    for sp in re_map["custom_look_preservation"]["spans"]:
        ss = int(sp["off_start"], 16)
        se = int(sp["off_end"], 16)
        assert patched_bytes[ss:se] == live_bytes[ss:se], (
            f"Custom-look span {sp['off_start']}..{sp['off_end']} modified!"
        )

    output.mkdir(parents=True, exist_ok=True)
    write_output(out_bin, patched_bytes)
    out_sha = hashlib.sha256(patched_bytes).hexdigest()
    assert out_bin.stat().st_size == EXPECTED_SIZE
    assert hashlib.sha256(out_bin.read_bytes()).hexdigest() == out_sha

    manifest = {
        "schema": "a7c2_cp_patch_manifest_v1",
        "live_device_enabled": False,
        "input_binary": {
            "path": re_map["binary"]["path"],
            "size": EXPECTED_SIZE,
            "sha256": re_map["binary"]["sha256"],
        },
        "output_binary": {
            "path": out_bin.name,
            "size": EXPECTED_SIZE,
            "size_delta": 0,
            "sha256": out_sha,
            "diff_byte_count": diff_count,
            "diff_budget_max_bytes": 8192,
        },
        "custom_look_preservation": {
            "spans_checked": len(re_map["custom_look_preservation"]["spans"]),
            "all_spans_byte_identical": True,
        },
        "caves": {
            "text_rodata": {
                "va_start": hex(TEXT_CAVE_START),
                "va_end": hex(TEXT_CAVE_START + len(payload)),
                "payload_bytes": len(payload),
                "limit_va": hex(TEXT_CAVE_LIMIT),
            },
            "bss": {
                "va_start": hex(BSS_CAVE_START),
                "va_end": hex(BSS_CAVE_START + bss_size),
                "bss_bytes": bss_size,
                "limit_va": hex(BSS_CAVE_LIMIT),
            },
        },
        "mmu_patches": mmu_records,
        "hooks": hook_records,
    }
    if dest is not None or baseline_dir is not None:
        manifest["profile"] = profile
    if profile != scan_cp_anchors.DEFAULT_PROFILE:
        manifest["symbols"] = {k: hex(v) for k, v in sorted(syms.items()) if k.startswith("aspect_")}
    write_output(out_manifest, json.dumps(manifest, indent=2) + "\n")
    print(
        f"[OK] Built {out_bin} (size={EXPECTED_SIZE} B, delta=+0 B, diff_bytes={diff_count} B, "
        f"text={len(payload)} B, bss={bss_size} B, "
        f"{len(re_map['custom_look_preservation']['spans'])} spans preserved, sha256={out_sha})"
    )
    return manifest


def main(profile: str = scan_cp_anchors.DEFAULT_PROFILE, baseline_dir: Path | None = None,
         out_dir: Path | None = None) -> int:
    build(profile, baseline_dir, out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(**scan_cp_anchors.cli_args(__doc__)))
