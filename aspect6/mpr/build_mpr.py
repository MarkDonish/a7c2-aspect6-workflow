#!/usr/bin/env python3
"""Offline builder for Sony A7C II 2.01 patched libmpr.so (Aspect6 Hook A + Hook B).

1. Runs re_verify_mpr.py and validates aspect6/mpr/mpr_re_map.json.
2. Compiles aspect6/mpr/src/mpr_aspect6.S with aspect6/mpr/src/mpr_aspect6.ld
   using .venv/bin/python -m ziglang cc -target aarch64-freestanding-none -nostdlib.
3. Injects the compiled cave payload at 0x2e4540 (within safe RX cave [0x2e4540, 0x2e5000)).
4. Extends PT_LOAD[0] p_filesz and p_memsz to cover the cave payload (+0 B file growth).
5. Patches 0x26e898 -> b hook_a_jpeg_exif_sof0 and 0x26d6d4 -> b hook_b_playback_jpeg_layout.
6. Verifies all patched instructions with Capstone and pyelftools, asserts
   len(patched) == 3,528,576 (+0 B) and diff_bytes < 1024 (< 1 KiB), and writes
   aspect6/mpr/out/libmpr.so and aspect6/mpr/out/mpr_patch_manifest.json.
"""
from __future__ import annotations

import argparse
import hashlib
from importlib.util import module_from_spec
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

if __package__:
    from . import re_verify_mpr
else:
    import re_verify_mpr

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

MPR_DIR = Path(__file__).resolve().parent
from offline_paths import check_output, write_output  # noqa: E402

WORKSPACE = MPR_DIR.parents[1]
SPEC_PATH = WORKSPACE / "aspect6/config/aspect6_spec.json"
LIVE_MPR = re_verify_mpr.LIVE_MPR
RE_MAP_JSON = MPR_DIR / "mpr_re_map.json"
SRC_ASM = MPR_DIR / "src/mpr_aspect6.S"
SRC_LD = MPR_DIR / "src/mpr_aspect6.ld"
ZIG_CACHE_DIR = MPR_DIR / ".zig-cache"
OUT_DIR = MPR_DIR / "out"
OUT_SO = OUT_DIR / "libmpr.so"
OUT_MANIFEST = OUT_DIR / "mpr_patch_manifest.json"

EXPECTED_MPR_SIZE = 3528576
EXPECTED_MPR_SHA256 = "4fb6d886c1ac620399d09c9c2ffc074315968cf0ada764062913c4e0783fc7f9"
CAVE_START = 0x2E4540
CAVE_LIMIT = 0x2E5000
HOOK_A_PATCH_VA = 0x26E898
HOOK_A_RESUME_VA = 0x26E89C
HOOK_B_PATCH_VA = 0x26D6D4
HOOK_B_RESUME_VA = 0x26D6D8


def encode_b(src_va: int, dst_va: int) -> bytes:
    delta = dst_va - src_va
    assert delta % 4 == 0, f"Unaligned branch delta: {delta}"
    imm = delta >> 2
    assert -(1 << 25) <= imm < (1 << 25), f"Branch out of +/-128 MiB range: {hex(delta)}"
    insn = 0x14000000 | (imm & 0x03FFFFFF)
    return struct.pack("<I", insn)


def disasm_one(md: Cs, code: bytes, va: int) -> tuple[str, str]:
    insns = list(md.disasm(code, va))
    assert len(insns) == 1, f"Expected 1 instruction at {hex(va)}, got {len(insns)}"
    return insns[0].mnemonic, insns[0].op_str


def compile_cave_stub(cache_dir: Path = ZIG_CACHE_DIR) -> tuple[bytes, dict[str, int]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    elf_out = cache_dir / "mpr_aspect6.elf"
    env = os.environ.copy()
    env["ZIG_GLOBAL_CACHE_DIR"] = str(cache_dir)
    env["ZIG_LOCAL_CACHE_DIR"] = str(cache_dir)
    env["TMPDIR"] = str(cache_dir)

    cmd = [
        sys.executable,
        "-m",
        "ziglang",
        "cc",
        "-target",
        "aarch64-freestanding-none",
        "-nostdlib",
        f"-Wl,-T,{SRC_LD}",
        "-Wl,-e,hook_a_jpeg_exif_sof0",
        "-o",
        str(elf_out),
        str(SRC_ASM),
    ]
    subprocess.run(cmd, cwd=str(MPR_DIR), env=env, check=True)

    elf_bytes = elf_out.read_bytes()
    elf = ELFFile(BytesIO(elf_bytes))
    text_sec = elf.get_section_by_name(".text")
    assert text_sec is not None, "Missing .text section in compiled stub"
    assert text_sec["sh_addr"] == CAVE_START, f"Unexpected .text sh_addr: {hex(text_sec['sh_addr'])}"
    payload = text_sec.data()
    assert len(payload) > 0 and len(payload) % 4 == 0
    assert CAVE_START + len(payload) <= CAVE_LIMIT, (
        f"Cave payload overflows [0x2e4540, 0x2e5000): end={hex(CAVE_START + len(payload))}"
    )

    symtab = elf.get_section_by_name(".symtab")
    assert symtab is not None, "Missing .symtab section in compiled stub"
    syms = {s.name: int(s["st_value"]) for s in symtab.iter_symbols() if s.name}
    for req in (
        "hook_a_jpeg_exif_sof0",
        "hook_b_playback_jpeg_layout",
        "aspect6_size_pairs",
        "native_jpeg_header_resume",
        "native_jpeg_layout_resume",
    ):
        assert req in syms, f"Missing symbol {req} in compiled stub"

    assert syms["hook_a_jpeg_exif_sof0"] == CAVE_START
    assert syms["native_jpeg_header_resume"] == HOOK_A_RESUME_VA
    assert syms["native_jpeg_layout_resume"] == HOOK_B_RESUME_VA

    return payload, syms


def build(baseline_dir: Path | None = None, out_dir: Path | None = None) -> dict:
    source = LIVE_MPR if baseline_dir is None else baseline_dir / LIVE_MPR.name
    output = out_dir or OUT_DIR
    binary, manifest_path = output / OUT_SO.name, output / OUT_MANIFEST.name
    check_output(output, directory=True)
    check_output(binary)
    check_output(manifest_path)
    verifier = re_verify_mpr
    if baseline_dir is not None or out_dir is not None:
        protected = (source.parent, WORKSPACE / "backups", WORKSPACE / "extracted", WORKSPACE / "refs")
        if any(output.resolve().is_relative_to(path.resolve()) for path in protected):
            raise ValueError("MPR output overlaps a protected input")
        # The verifier takes its paths from module globals. Keep its overrides private.
        verifier = module_from_spec(re_verify_mpr.__spec__)
        re_verify_mpr.__spec__.loader.exec_module(verifier)
        verifier.LIVE_MPR = source
        verifier.OUT_JSON = output / RE_MAP_JSON.name
        output.mkdir(parents=True, exist_ok=True)
    assert verifier.main() == 0, "re_verify_mpr failed"
    re_map = json.loads(verifier.OUT_JSON.read_text(encoding="utf-8"))
    assert re_map["hook_a_jpeg_exif_sof0"]["status"] == "PROVEN"
    assert re_map["hook_b_playback_jpeg_layout"]["status"] == "PROVEN"

    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    orig_bytes = source.read_bytes()
    assert len(orig_bytes) == EXPECTED_MPR_SIZE
    assert hashlib.sha256(orig_bytes).hexdigest() == EXPECTED_MPR_SHA256

    if out_dir is None:
        payload, syms = compile_cave_stub()
    else:
        with TemporaryDirectory(dir=output, prefix=".zig-") as cache:
            payload, syms = compile_cave_stub(Path(cache).resolve())
    hook_a_va = syms["hook_a_jpeg_exif_sof0"]
    hook_b_va = syms["hook_b_playback_jpeg_layout"]
    pairs_va = syms["aspect6_size_pairs"]

    # Verify embedded 18 dimension pairs in compiled payload match aspect6_spec.json
    pairs_off = pairs_va - CAVE_START
    embedded_pairs = []
    for i in range(18):
        w, h = struct.unpack_from("<II", payload, pairs_off + i * 8)
        embedded_pairs.append([w, h])
    assert embedded_pairs == spec["all_18_size_pairs"], (
        f"Embedded size pairs mismatch: {embedded_pairs} != {spec['all_18_size_pairs']}"
    )

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    # Confirm original instructions at patch sites
    assert orig_bytes[HOOK_A_PATCH_VA : HOOK_A_PATCH_VA + 4].hex() == "ff0330d1"
    assert disasm_one(md, orig_bytes[HOOK_A_PATCH_VA : HOOK_A_PATCH_VA + 4], HOOK_A_PATCH_VA) == (
        "sub",
        "sp, sp, #0xc00",
    )
    assert orig_bytes[HOOK_B_PATCH_VA : HOOK_B_PATCH_VA + 4].hex() == "40008052"
    assert disasm_one(md, orig_bytes[HOOK_B_PATCH_VA : HOOK_B_PATCH_VA + 4], HOOK_B_PATCH_VA) == (
        "mov",
        "w0, #2",
    )
    assert not any(orig_bytes[CAVE_START:CAVE_LIMIT]), "Cave range [0x2e4540, 0x2e5000) is not all-zero"

    patched = bytearray(orig_bytes)

    # 1. Inject compiled cave payload at 0x2e4540
    cave_end = CAVE_START + len(payload)
    assert cave_end <= CAVE_LIMIT
    patched[CAVE_START:cave_end] = payload

    # 2. Update PT_LOAD[0] p_filesz (+0x20 in Phdr[0]) and p_memsz (+0x28 in Phdr[0])
    phdr0_off = 0x40
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
        "<IIQQQQQQ", patched, phdr0_off
    )
    assert p_type == 1 and p_flags == 5 and p_offset == 0 and p_vaddr == 0
    assert p_filesz == 0x2E4534 and p_memsz == 0x2E4534
    struct.pack_into("<QQ", patched, phdr0_off + 0x20, cave_end, cave_end)

    # 3. Patch Hook A at 0x26e898 -> b hook_a_jpeg_exif_sof0
    branch_a = encode_b(HOOK_A_PATCH_VA, hook_a_va)
    patched[HOOK_A_PATCH_VA : HOOK_A_PATCH_VA + 4] = branch_a
    assert disasm_one(md, branch_a, HOOK_A_PATCH_VA) == ("b", f"#{hex(hook_a_va)}")

    # 4. Patch Hook B at 0x26d6d4 -> b hook_b_playback_jpeg_layout
    branch_b = encode_b(HOOK_B_PATCH_VA, hook_b_va)
    patched[HOOK_B_PATCH_VA : HOOK_B_PATCH_VA + 4] = branch_b
    assert disasm_one(md, branch_b, HOOK_B_PATCH_VA) == ("b", f"#{hex(hook_b_va)}")

    patched_bytes = bytes(patched)
    assert len(patched_bytes) == EXPECTED_MPR_SIZE, f"File size changed: {len(patched_bytes)}"

    diff_bytes = sum(1 for a, b in zip(orig_bytes, patched_bytes) if a != b)
    assert 0 < diff_bytes < 1024, f"Diff byte count {diff_bytes} exceeds 1 KiB budget"

    # Re-parse patched ELF with pyelftools to confirm structural integrity
    patched_elf = ELFFile(BytesIO(patched_bytes))
    seg0 = patched_elf.get_segment(0)
    seg1 = patched_elf.get_segment(1)
    assert seg0["p_filesz"] == cave_end and seg0["p_memsz"] == cave_end
    assert seg0["p_filesz"] < (seg1["p_offset"] & ~0xFFF)

    output.mkdir(parents=True, exist_ok=True)
    write_output(binary, patched_bytes)
    patched_sha256 = hashlib.sha256(patched_bytes).hexdigest()
    assert binary.stat().st_size == EXPECTED_MPR_SIZE
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == patched_sha256

    manifest = {
        "schema": "a7c2_mpr_patch_manifest_v1",
        "input_binary": {
            "path": source.name,
            "size": EXPECTED_MPR_SIZE,
            "sha256": EXPECTED_MPR_SHA256,
        },
        "output_binary": {
            "path": binary.name,
            "size": len(patched_bytes),
            "size_delta": len(patched_bytes) - EXPECTED_MPR_SIZE,
            "sha256": patched_sha256,
            "diff_byte_count": diff_bytes,
            "diff_budget_max_bytes": 1024,
        },
        "pt_load_0_update": {
            "phdr_file_offset": "0x40",
            "old_p_filesz": "0x2e4534",
            "old_p_memsz": "0x2e4534",
            "new_p_filesz": hex(cave_end),
            "new_p_memsz": hex(cave_end),
            "cave_start": hex(CAVE_START),
            "cave_end": hex(cave_end),
            "cave_payload_bytes": len(payload),
            "safe_cave_limit": hex(CAVE_LIMIT),
        },
        "hooks": {
            "hook_a_jpeg_exif_sof0": {
                "patch_va": hex(HOOK_A_PATCH_VA),
                "replaced_insn": "sub sp, sp, #0xc00",
                "replaced_bytes_hex": "ff0330d1",
                "patched_insn": f"b #{hex(hook_a_va)}",
                "patched_bytes_hex": branch_a.hex(),
                "cave_entry_va": hex(hook_a_va),
                "resume_va": hex(HOOK_A_RESUME_VA),
                "reserved_exif_src_offset": "0x10b4",
                "exif_src_size_bytes": 188,
            },
            "hook_b_playback_jpeg_layout": {
                "patch_va": hex(HOOK_B_PATCH_VA),
                "replaced_insn": "mov w0, #2",
                "replaced_bytes_hex": "40008052",
                "patched_insn": f"b #{hex(hook_b_va)}",
                "patched_bytes_hex": branch_b.hex(),
                "cave_entry_va": hex(hook_b_va),
                "resume_va": hex(HOOK_B_RESUME_VA),
                "size_pairs_va": hex(pairs_va),
                "size_pairs_count": len(embedded_pairs),
            },
        },
    }
    write_output(manifest_path, json.dumps(manifest, indent=2) + "\n")
    print(
        f"[OK] Built {binary} (size={len(patched_bytes)} B, delta=+0 B, "
        f"diff_bytes={diff_bytes} B, cave={hex(CAVE_START)}..{hex(cave_end)}, sha256={patched_sha256})"
    )
    return manifest


def main() -> int:
    build()
    return 0


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    raise SystemExit(main())
