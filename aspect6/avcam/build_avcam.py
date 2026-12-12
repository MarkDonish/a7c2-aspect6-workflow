#!/usr/bin/env python3
"""Offline builder for Sony A7C II 2.01 patched av-cam.bin (Aspect6 v6 .text Hooks).

1. Runs re_verify_avcam.py and validates aspect6/avcam/avcam_re_map.json.
2. Compiles aspect6/avcam/src/avcam_aspect6.S with aspect6/avcam/src/avcam_aspect6.ld
   using .venv/bin/python -m ziglang cc -target aarch64-freestanding-none -nostdlib.
3. Injects compiled sections strictly inside .text [0x000c40, 0x309200):
   - .r_w4   (0x000d50..0x000d80, 48 B)
   - .r_w5_c (0x000eec..0x000f00, 20 B)
   - .r_w5_d (0x000fac..0x000fc0, 20 B)
   - .r_w5_a (0x0010a4..0x0010dc, 56 B)
   - .r_w5_b (0x001294..0x0012c0, 44 B)
   - .r_slot (0x1f4570..0x1f4698, 296 B — set_both_slots + native_set_slot_dims + W1/W2)
4. Patches 4 call sites (4 B BL each):
   - Window 1: 0x1f38a8 (1d000094) -> bl hook_w1_main_ctor
   - Window 2: 0x1f38cc (14000094) -> bl hook_w2_sub_ctor
   - Window 4: 0x205e68 (b0080094) -> bl hook_w4_scn
   - Window 5: 0x206000 (52080094) -> bl hook_w5_thm
5. Verifies ZERO modified bytes in [0x000000, 0x000c40) (LIRO header + liro.ko
   import table 0x1ec..0x884) and ZERO modified bytes in [0x309200, EXPECTED_SIZE).
"""
from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

import re_verify_avcam

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

AVCAM_DIR = Path(__file__).resolve().parent
from offline_paths import check_output, write_output  # noqa: E402

WORKSPACE = AVCAM_DIR.parents[1]
SPEC_PATH = WORKSPACE / "aspect6/config/aspect6_spec.json"
LIVE_AVCAM = re_verify_avcam.LIVE_AVCAM
RE_MAP_JSON = AVCAM_DIR / "avcam_re_map.json"
SRC_ASM = AVCAM_DIR / "src/avcam_aspect6.S"
SRC_LD = AVCAM_DIR / "src/avcam_aspect6.ld"
ZIG_CACHE_DIR = AVCAM_DIR / ".zig-cache"
OUT_DIR = AVCAM_DIR / "out"
OUT_BIN = OUT_DIR / "av-cam.bin"
OUT_MANIFEST = OUT_DIR / "avcam_patch_manifest.json"

BASE_VA = 0xFFFFFFC001000000
EXPECTED_SIZE = 13797088
EXPECTED_SHA256 = "90343f5f2edc0393ad8809d907cfe648dfd3a82ce0ef39cf06167929d8955096"
RX_START = re_verify_avcam.RX_START
RX_END = re_verify_avcam.RX_END

PATCH_SITES = {
    "window_1_main_ctor": {
        "offset": 0x1F38A8,
        "orig_hex": "1d000094",
        "orig_disasm": ("bl", hex(BASE_VA + 0x1F391C)),
        "symbol": "hook_w1_main_ctor",
    },
    "window_2_sub_ctor": {
        "offset": 0x1F38CC,
        "orig_hex": "14000094",
        "orig_disasm": ("bl", hex(BASE_VA + 0x1F391C)),
        "symbol": "hook_w2_sub_ctor",
    },
    "window_4_scn": {
        "offset": 0x205E68,
        "orig_hex": "b0080094",
        "orig_disasm": ("bl", hex(BASE_VA + 0x208128)),
        "symbol": "hook_w4_scn",
    },
    "window_5_thm": {
        "offset": 0x206000,
        "orig_hex": "52080094",
        "orig_disasm": ("bl", hex(BASE_VA + 0x208148)),
        "symbol": "hook_w5_thm",
    },
}


def encode_bl(src_va: int, dst_va: int) -> bytes:
    delta = dst_va - src_va
    assert delta % 4 == 0, f"Unaligned branch delta: {delta}"
    imm = delta >> 2
    assert -(1 << 25) <= imm < (1 << 25), f"BL out of +/-128 MiB range: {hex(delta)}"
    insn = 0x94000000 | (imm & 0x03FFFFFF)
    return struct.pack("<I", insn)


def disasm_one(md: Cs, code: bytes, va: int) -> tuple[str, str]:
    insns = list(md.disasm(code, va))
    assert len(insns) == 1, f"Expected 1 instruction at {hex(va)}, got {len(insns)}"
    return insns[0].mnemonic, insns[0].op_str


def compile_text_sections() -> tuple[dict[str, bytes], dict[str, int]]:
    ZIG_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    elf_out = ZIG_CACHE_DIR / "avcam_aspect6.elf"
    env = os.environ.copy()
    env["ZIG_GLOBAL_CACHE_DIR"] = str(ZIG_CACHE_DIR)
    env["ZIG_LOCAL_CACHE_DIR"] = str(ZIG_CACHE_DIR)
    env["TMPDIR"] = str(ZIG_CACHE_DIR)

    cmd = [
        sys.executable,
        "-m",
        "ziglang",
        "cc",
        "-target",
        "aarch64-freestanding-none",
        "-nostdlib",
        "-Wl,-T,src/avcam_aspect6.ld",
        "-Wl,--build-id=none",
        "-o",
        str(elf_out),
        str(SRC_ASM),
    ]
    subprocess.run(cmd, cwd=str(AVCAM_DIR), env=env, check=True)

    elf_bytes = elf_out.read_bytes()
    elf = ELFFile(BytesIO(elf_bytes))
    sections: dict[str, bytes] = {}
    for name, reg in re_verify_avcam.TEXT_REGIONS.items():
        sec = elf.get_section_by_name(f".{name}")
        assert sec is not None, f"Missing .{name} section in compiled stub"
        exp_va = BASE_VA + reg["start"]
        cap = reg["end"] - reg["start"]
        assert sec["sh_addr"] == exp_va, f"Unexpected .{name} sh_addr: {hex(sec['sh_addr'])} != {hex(exp_va)}"
        data = sec.data()
        assert 0 < len(data) <= cap, f".{name} overflows [{hex(reg['start'])}, {hex(reg['end'])}): len={len(data)} > {cap}"
        assert len(data) % 4 == 0, f".{name} length not 4-byte aligned: {len(data)}"
        sections[name] = data

    symtab = elf.get_section_by_name(".symtab")
    assert symtab is not None, "Missing .symtab section in compiled stub"
    syms = {s.name: int(s["st_value"]) for s in symtab.iter_symbols() if s.name}
    for req in (
        "set_both_slots",
        "native_set_slot_dims",
        "hook_w1_main_ctor",
        "hook_w2_sub_ctor",
        "hook_w4_scn",
        "hook_w5_thm",
        "native_format_ctor",
        "native_get_scn_size",
        "native_get_thm_size",
    ):
        assert req in syms, f"Missing symbol {req} in compiled stub"

    assert syms["set_both_slots"] == BASE_VA + 0x1F4570
    assert syms["native_format_ctor"] == BASE_VA + 0x1F391C
    assert syms["native_get_scn_size"] == BASE_VA + 0x208128
    assert syms["native_get_thm_size"] == BASE_VA + 0x208148

    return sections, syms


def build() -> dict:
    check_output(OUT_DIR, directory=True)
    check_output(OUT_BIN)
    check_output(OUT_MANIFEST)
    assert re_verify_avcam.main() == 0, "re_verify_avcam failed"
    re_map = json.loads(RE_MAP_JSON.read_text(encoding="utf-8"))
    assert re_map["text_regions"]["status"] == "PROVEN"
    assert re_map["pkt_to_formats"]["window_1_main_ctor"]["status"] == "PROVEN"
    assert re_map["pkt_to_formats"]["window_2_sub_ctor"]["status"] == "PROVEN"
    assert re_map["window_4_scn"]["status"] == "PROVEN"
    assert re_map["window_5_thm"]["status"] == "PROVEN"

    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    assert spec["live_device_enabled"] is False
    orig_bytes = LIVE_AVCAM.read_bytes()
    assert len(orig_bytes) == EXPECTED_SIZE
    assert hashlib.sha256(orig_bytes).hexdigest() == EXPECTED_SHA256

    sections, syms = compile_text_sections()
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    patched = bytearray(orig_bytes)
    allowed_diff_ranges: list[tuple[int, int]] = []
    region_records: dict[str, dict] = {}

    for name, reg in re_verify_avcam.TEXT_REGIONS.items():
        payload = sections[name]
        s = reg["start"]
        va = BASE_VA + s
        e = s + len(payload)
        assert RX_START <= s < e <= RX_END
        insns = list(md.disasm(payload, va))
        assert sum(len(ins.bytes) for ins in insns) == len(payload), (
            f"Compiled section .{name} contains undecodable instruction data"
        )
        patched[s:e] = payload
        allowed_diff_ranges.append((s, e))
        region_records[name] = {
            "file_start": hex(s),
            "file_end": hex(e),
            "va_start": hex(va),
            "va_end": hex(BASE_VA + e),
            "payload_bytes": len(payload),
            "capacity_bytes": reg["end"] - reg["start"],
            "disasm": [f"{hex(i.address)}: {i.mnemonic} {i.op_str}".strip() for i in insns],
        }

    hook_records = {}
    for name, info in PATCH_SITES.items():
        off = info["offset"]
        va = BASE_VA + off
        dst_va = syms[info["symbol"]]
        orig_slice = orig_bytes[off : off + 4]
        assert orig_slice.hex() == info["orig_hex"], (
            f"{name} original bytes mismatch: {orig_slice.hex()} != {info['orig_hex']}"
        )
        orig_mn, orig_op = disasm_one(md, orig_slice, va)
        assert orig_mn == info["orig_disasm"][0] and info["orig_disasm"][1] in orig_op

        branch_bytes = encode_bl(va, dst_va)
        patched[off : off + 4] = branch_bytes
        patched_mn, patched_op = disasm_one(md, branch_bytes, va)
        assert (patched_mn, patched_op) == ("bl", f"#{hex(dst_va)}")

        allowed_diff_ranges.append((off, off + 4))
        hook_records[name] = {
            "patch_file_offset": hex(off),
            "patch_va": hex(va),
            "replaced_insn": f"{orig_mn} {orig_op}",
            "replaced_bytes_hex": info["orig_hex"],
            "patched_insn": f"{patched_mn} {patched_op}",
            "patched_bytes_hex": branch_bytes.hex(),
            "target_symbol": info["symbol"],
            "target_va": hex(dst_va),
            "target_offset": hex(dst_va - BASE_VA),
            "resume_va": hex(va + 4),
        }

    patched_bytes = bytes(patched)
    assert len(patched_bytes) == EXPECTED_SIZE, f"File size changed: {len(patched_bytes)}"

    # Confirm zero modifications in [0x000000, 0x000c40), [0x309200, EOF), or outside allowed ranges
    diff_offsets = [i for i, (a, b) in enumerate(zip(orig_bytes, patched_bytes)) if a != b]
    for off in diff_offsets:
        assert RX_START <= off < RX_END, f"Modified byte outside .text RX [{hex(RX_START)}, {hex(RX_END)}) at {hex(off)}"
        assert any(lo <= off < hi for lo, hi in allowed_diff_ranges), (
            f"Unexpected modified byte outside allowed ranges at {hex(off)}"
        )

    diff_bytes = len(diff_offsets)
    assert 0 < diff_bytes < 2048, f"Diff byte count {diff_bytes} >= 2048 B budget"

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    write_output(OUT_BIN, patched_bytes)
    patched_sha256 = hashlib.sha256(patched_bytes).hexdigest()
    assert OUT_BIN.stat().st_size == EXPECTED_SIZE
    assert hashlib.sha256(OUT_BIN.read_bytes()).hexdigest() == patched_sha256

    manifest = {
        "schema": "a7c2_avcam_patch_manifest_v2",
        "base_va": hex(BASE_VA),
        "rx_range": [hex(RX_START), hex(RX_END)],
        "input_binary": {
            "path": LIVE_AVCAM.name,
            "size": EXPECTED_SIZE,
            "sha256": EXPECTED_SHA256,
        },
        "output_binary": {
            "path": OUT_BIN.name,
            "size": len(patched_bytes),
            "size_delta": len(patched_bytes) - EXPECTED_SIZE,
            "sha256": patched_sha256,
            "diff_byte_count": diff_bytes,
            "diff_budget_max_bytes": 2048,
        },
        "text_regions": region_records,
        "symbols": {k: hex(v) for k, v in syms.items() if k in (
            "set_both_slots", "native_set_slot_dims",
            "hook_w1_main_ctor", "hook_w2_sub_ctor", "hook_w4_scn", "hook_w5_thm",
        )},
        "hooks": hook_records,
    }
    write_output(OUT_MANIFEST, json.dumps(manifest, indent=2) + "\n")
    print(
        f"[OK] Built {OUT_BIN} (size={len(patched_bytes)} B, delta=+0 B, "
        f"diff_bytes={diff_bytes} B, regions={len(region_records)}, sha256={patched_sha256})"
    )
    return manifest


def main() -> int:
    build()
    return 0


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    raise SystemExit(main())
