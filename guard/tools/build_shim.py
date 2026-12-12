#!/usr/bin/env python3
"""Build and ELF-audit the freestanding AArch64 bootin_shim.elf using .venv ziglang."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

GUARD_DIR = Path(__file__).resolve().parent.parent
PHASE1_ROOT = GUARD_DIR.parent
_LOCAL_VENV = PHASE1_ROOT / ".venv/bin/python"
VENV_PY = _LOCAL_VENV if _LOCAL_VENV.exists() else Path(sys.executable)
INCLUDE_DIR = GUARD_DIR / "include"
SRC_START = GUARD_DIR / "src/start.S"
SRC_MAIN = GUARD_DIR / "src/bootin_shim.c"
BUILD_DIR = GUARD_DIR / "build"
OUT_ELF = BUILD_DIR / "bootin_shim.elf"
MANIFEST_JSON = BUILD_DIR / "build_manifest.json"
MAX_ELF_BYTES = 16384


def build() -> dict:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    ver_res = subprocess.run(
        [str(VENV_PY), "-m", "ziglang", "version"],
        check=True,
        capture_output=True,
        text=True,
    )
    zig_version = ver_res.stdout.strip()

    cmd = [
        str(VENV_PY),
        "-m",
        "ziglang",
        "cc",
        "-target",
        "aarch64-linux-musl",
        "-Os",
        "-Wall",
        "-Wextra",
        "-Wsometimes-uninitialized",
        "-Wconditional-uninitialized",
        "-Werror",
        "-ffreestanding",
        "-fno-builtin",
        "-nostdlib",
        "-static",
        "-fno-stack-protector",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-mgeneral-regs-only",
        "-mcpu=generic-fp_armv8-neon",
        "-Wl,--build-id=none",
        "-Wl,--gc-sections",
        "-Wl,-s",
        "-Wl,-z,max-page-size=4096",
        "-Wl,-z,common-page-size=4096",
        "-I",
        str(INCLUDE_DIR),
        str(SRC_START),
        str(SRC_MAIN),
        "-o",
        str(OUT_ELF),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"zig cc failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")

    elf_bytes = OUT_ELF.read_bytes()
    if len(elf_bytes) > MAX_ELF_BYTES:
        raise AssertionError(f"ELF size {len(elf_bytes)} exceeds cap {MAX_ELF_BYTES} bytes")

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    simd_re = re.compile(r"\b[vqds](?:[0-9]|[12][0-9]|3[01])\b")
    armv81_plus = {
        "cas", "casa", "casal", "casl", "casb", "cash", "casp",
        "swp", "swpa", "swpal", "swpl", "swpb", "swph",
        "ldadd", "ldadda", "ldaddal", "ldaddl", "ldaddb", "ldaddh",
        "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin",
        "stadd", "stclr", "steor", "stset",
        "paciasp", "autiasp", "pacibsp", "autibsp", "bti", "xpaclri",
        "retaa", "retab", "blraa", "blrab",
    }

    with OUT_ELF.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_AARCH64", f"Bad e_machine: {elf['e_machine']}"
        assert elf["e_type"] == "ET_EXEC", f"Expected ET_EXEC, got {elf['e_type']}"

        for sec in elf.iter_sections():
            if sec.name in (".interp", ".dynamic"):
                raise AssertionError(f"Unexpected dynamic section: {sec.name}")

        segments = []
        entry_off = None
        for seg in elf.iter_segments():
            if seg["p_type"] in ("PT_INTERP", "PT_DYNAMIC"):
                raise AssertionError(f"Unexpected dynamic segment: {seg['p_type']}")
            if seg["p_type"] == "PT_LOAD":
                vaddr = seg["p_vaddr"]
                memsz = seg["p_memsz"]
                filesz = seg["p_filesz"]
                off = seg["p_offset"]
                segments.append({
                    "vaddr": hex(vaddr),
                    "offset": hex(off),
                    "filesz": filesz,
                    "memsz": memsz,
                    "flags": seg["p_flags"],
                })
                if vaddr <= elf["e_entry"] < vaddr + filesz:
                    entry_off = off + (elf["e_entry"] - vaddr)

        total_text_insns = 0
        simd_insns = []
        armv81_insns = []
        for sec in elf.iter_sections():
            if (sec["sh_flags"] & 0x4) and sec["sh_size"] > 0:
                s_off = int(sec["sh_offset"])
                s_addr = int(sec["sh_addr"])
                s_size = int(sec["sh_size"])
                insns = list(md.disasm(elf_bytes[s_off : s_off + s_size], s_addr))
                assert len(insns) * 4 == s_size, (
                    f"{sec.name} decoded {len(insns) * 4} B of {s_size} B"
                )
                total_text_insns += len(insns)
                for ins in insns:
                    if (
                        simd_re.search(ins.op_str)
                        or ins.mnemonic.startswith(("movi", "dup", "ld1", "st1", "cmeq"))
                    ):
                        simd_insns.append(f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")
                    if (
                        ins.mnemonic in armv81_plus
                        or ins.mnemonic.startswith(("pac", "aut", "bti", "cas", "ldadd", "stadd", "swp"))
                    ):
                        armv81_insns.append(f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")
        assert not simd_insns, f"Forbidden FP/SIMD instructions in bootin_shim.elf: {simd_insns[:5]}"
        assert not armv81_insns, f"Forbidden ARMv8.1+/PAC/BTI instructions in bootin_shim.elf: {armv81_insns[:5]}"

    assert entry_off is not None, "Entry point not within any PT_LOAD segment"
    entry_insns = [
        f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip()
        for ins in md.disasm(elf_bytes[entry_off : entry_off + 40], elf["e_entry"])
    ]
    assert entry_insns, "Failed to disassemble ELF entry"

    rel_elf = OUT_ELF.resolve().relative_to(PHASE1_ROOT.resolve()).as_posix() if OUT_ELF.resolve().is_relative_to(PHASE1_ROOT.resolve()) else str(OUT_ELF)
    manifest = {
        "elf_path": rel_elf,
        "elf_bytes": len(elf_bytes),
        "elf_sha256": hashlib.sha256(elf_bytes).hexdigest(),
        "zig_version": zig_version,
        "e_machine": elf["e_machine"],
        "e_type": elf["e_type"],
        "e_entry": hex(elf["e_entry"]),
        "total_text_insns": total_text_insns,
        "simd_insn_count": len(simd_insns),
        "armv81_plus_insn_count": len(armv81_insns),
        "pt_load_segments": segments,
        "entry_disasm": entry_insns[:10],
    }
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    m = build()
    print(f"[OK] Built {m['elf_path']} ({m['elf_bytes']} bytes, sha256={m['elf_sha256']})")
    print(f"[OK] Entry {m['e_entry']}, segments={len(m['pt_load_segments'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
