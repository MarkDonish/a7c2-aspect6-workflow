#!/usr/bin/env python3
"""Build and ELF-audit the freestanding AArch64 Aspect6 v2 aspect_tx_shim.elf."""
from __future__ import annotations

import argparse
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
sys.path.insert(0, str(GUARD_DIR / "tools"))

import aspect_transaction as tx

_LOCAL_VENV = PHASE1_ROOT / ".venv/bin/python"
VENV_PY = _LOCAL_VENV if _LOCAL_VENV.exists() else Path(sys.executable)
INCLUDE_DIR = GUARD_DIR / "include"
SRC_START = GUARD_DIR / "src/start.S"
SRC_MAIN = GUARD_DIR / "src/aspect_tx.c"
BUILD_DIR = GUARD_DIR / "build"
DEFAULT_FWD_ARD = PHASE1_ROOT / "aspect6/out/forward_aspect6_offline_v2.ard1"
DEFAULT_REV_ARD = PHASE1_ROOT / "aspect6/out/rollback_aspect6_offline_v2.ard1"
DEFAULT_ELF = BUILD_DIR / "aspect_tx_shim.elf"
DEFAULT_MANIFEST = BUILD_DIR / "aspect_tx_build_manifest.json"
DEFAULT_MAX_ELF_BYTES = 32768


def _rel_or_str(path: Path) -> str:
    resolved = path.resolve()
    root_resolved = PHASE1_ROOT.resolve()
    return resolved.relative_to(root_resolved).as_posix() if resolved.is_relative_to(root_resolved) else str(path)


def audit_aarch64_elf(elf_bytes: bytes, max_elf_bytes: int) -> dict:
    if len(elf_bytes) > max_elf_bytes:
        raise AssertionError(f"ELF size {len(elf_bytes)} exceeds cap {max_elf_bytes} bytes")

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

    from io import BytesIO
    with BytesIO(elf_bytes) as bio:
        elf = ELFFile(bio)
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
        assert not simd_insns, f"Forbidden FP/SIMD instructions: {simd_insns[:5]}"
        assert not armv81_insns, f"Forbidden ARMv8.1+/PAC/BTI instructions: {armv81_insns[:5]}"

    assert entry_off is not None, "Entry point not within any PT_LOAD segment"
    entry_insns = [
        f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip()
        for ins in md.disasm(elf_bytes[entry_off : entry_off + 40], elf["e_entry"])
    ]
    assert entry_insns, "Failed to disassemble ELF entry"

    return {
        "e_machine": elf["e_machine"],
        "e_type": elf["e_type"],
        "e_entry": hex(elf["e_entry"]),
        "total_text_insns": total_text_insns,
        "simd_insn_count": len(simd_insns),
        "armv81_plus_insn_count": len(armv81_insns),
        "pt_load_segments": segments,
        "entry_disasm": entry_insns[:10],
    }


def build(
    forward_ard: Path = DEFAULT_FWD_ARD,
    rollback_ard: Path = DEFAULT_REV_ARD,
    out_elf: Path = DEFAULT_ELF,
    manifest_json: Path | None = DEFAULT_MANIFEST,
    extra_cflags: list[str] | None = None,
    max_elf_bytes: int = DEFAULT_MAX_ELF_BYTES,
) -> dict:
    out_elf.parent.mkdir(parents=True, exist_ok=True)

    ver_res = subprocess.run(
        [str(VENV_PY), "-m", "ziglang", "version"],
        check=True,
        capture_output=True,
        text=True,
    )
    zig_version = ver_res.stdout.strip()

    desc = tx.describe(forward_ard.read_bytes(), rollback_ard.read_bytes())
    pinned_h = out_elf.parent / f".{out_elf.stem}_pinned.h"
    pinned_h.write_text(tx.pinned_header(desc), encoding="utf-8")

    try:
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
            f'-DA6_TX_PINNED_HEADER="{pinned_h}"',
            *(extra_cflags or []),
            str(SRC_START),
            str(SRC_MAIN),
            "-o",
            str(out_elf),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"zig cc failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")
    finally:
        pinned_h.unlink(missing_ok=True)

    elf_bytes = out_elf.read_bytes()
    audit = audit_aarch64_elf(elf_bytes, max_elf_bytes=max_elf_bytes)

    manifest = {
        "schema": "a7c2_aspect_tx_build_manifest_v2_offline",
        "elf_path": _rel_or_str(out_elf),
        "elf_bytes": len(elf_bytes),
        "elf_sha256": hashlib.sha256(elf_bytes).hexdigest(),
        "forward_ard_path": _rel_or_str(forward_ard),
        "rollback_ard_path": _rel_or_str(rollback_ard),
        "tx_generation": desc["generation"],
        "forward_sha256": desc["forward_sha256"],
        "rollback_sha256": desc["rollback_sha256"],
        "zig_version": zig_version,
        **audit,
    }
    if manifest_json is not None:
        manifest_json.parent.mkdir(parents=True, exist_ok=True)
        manifest_json.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Build freestanding Aspect6 v2 aspect_tx_shim.elf.")
    parser.add_argument("--forward-ard", type=Path, default=DEFAULT_FWD_ARD)
    parser.add_argument("--rollback-ard", type=Path, default=DEFAULT_REV_ARD)
    parser.add_argument("--out-elf", type=Path, default=DEFAULT_ELF)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args()
    m = build(
        forward_ard=args.forward_ard,
        rollback_ard=args.rollback_ard,
        out_elf=args.out_elf,
        manifest_json=args.manifest,
    )
    print(
        f"[OK] Built {m['elf_path']} ({m['elf_bytes']} bytes, "
        f"sha256={m['elf_sha256']}, gen={m['tx_generation']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
