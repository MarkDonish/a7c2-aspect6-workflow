#!/usr/bin/env python3
"""Build and ELF/Capstone-audit Milestone 3 libJit.so guard worker & dlopen test harness."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

M3_DIR = Path(__file__).resolve().parent.parent
GUARD_DIR = M3_DIR.parent
PHASE1_ROOT = GUARD_DIR.parent
_LOCAL_VENV = PHASE1_ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
VENV_PY = Path(sys.executable)
if not importlib.util.find_spec("ziglang") and _LOCAL_VENV.is_file():
    VENV_PY = _LOCAL_VENV

SRC_C = M3_DIR / "src/m3_guard_worker_jit.c"
M3_INC = M3_DIR / "include"
GUARD_INC = GUARD_DIR / "include"
GUARD_SRC = GUARD_DIR / "src"
BUILD_DIR = M3_DIR / "build"
OUT_SO = BUILD_DIR / "m3_guard_worker.so"
MANIFEST_JSON = BUILD_DIR / "m3_build_manifest.json"

MAX_SO_BYTES = 32768


def zig_command() -> list[str]:
    """Prefer the active wheel, then native Zig, then the project venv."""
    if importlib.util.find_spec("ziglang"):
        return [sys.executable, "-B", "-m", "ziglang"]
    zig = shutil.which("zig")
    if zig:
        return [zig]
    if VENV_PY != Path(sys.executable):
        return [str(VENV_PY), "-B", "-m", "ziglang"]
    raise FileNotFoundError("Zig unavailable. Install ziglang in this Python or add zig to PATH.")


M3_DLOPEN_HARNESS_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char *JIT_PATH = "/tmp/jiritsu/libJit.so";
static const char *RES_PATH = "/tmp/jiritsu/a7c2_m3.res";

int main(int argc, char **argv) {
    const char *tag = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : "M3";
    void *h = dlopen(JIT_PATH, RTLD_LAZY);
    if (!h) {
        fprintf(stderr, "[%s] DLOPEN_ERR=%s\n", tag, dlerror());
        return 1;
    }
    printf("[%s] DLOPEN_OK=1\n", tag);

    int crc = dlclose(h);
    if (crc != 0) {
        fprintf(stderr, "[%s] DLCLOSE_ERR=%d (%s)\n", tag, crc, dlerror());
        return 2;
    }
    printf("[%s] DLCLOSE_OK=1\n", tag);

    int acc = access(JIT_PATH, F_OK);
    int unlinked = (acc != 0 && errno == ENOENT) ? 1 : 0;
    printf("[%s] UNLINKED_IMMEDIATELY=%d\n", tag, unlinked);
    if (!unlinked) {
        fprintf(stderr, "[%s] ERR_LIBJIT_STILL_EXISTS access=%d errno=%d\n", tag, acc, errno);
        return 3;
    }

    int fd = -1;
    for (int i = 0; i < 250; i++) {
        fd = open(RES_PATH, O_RDONLY);
        if (fd >= 0) {
            break;
        }
        struct timespec ts = {0, 20000000L}; /* 20 ms */
        nanosleep(&ts, NULL);
    }
    if (fd < 0) {
        fprintf(stderr, "[%s] ERR_RES_TIMEOUT errno=%d\n", tag, errno);
        return 4;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size != 204) {
        fprintf(stderr, "[%s] ERR_RES_STAT size=%lld\n", tag, (long long)st.st_size);
        close(fd);
        return 5;
    }

    uint8_t buf[204];
    size_t got = 0;
    while (got < sizeof(buf)) {
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "[%s] ERR_READ errno=%d\n", tag, errno);
            close(fd);
            return 6;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);

    if (got != sizeof(buf)) {
        fprintf(stderr, "[%s] ERR_SHORT_READ got=%zu\n", tag, got);
        return 7;
    }

    printf("M3_RES_HEX_%s=", tag);
    for (size_t i = 0; i < sizeof(buf); i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
    fflush(stdout);
    return 0;
}
"""


def audit_worker_so(so_path: Path) -> dict:
    so_bytes = so_path.read_bytes()
    if len(so_bytes) > MAX_SO_BYTES:
        raise AssertionError(f"{so_path.name} size {len(so_bytes)} exceeds {MAX_SO_BYTES} bytes")

    with so_path.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_AARCH64", f"Bad e_machine: {elf['e_machine']}"
        assert elf["e_type"] == "ET_DYN", f"Expected ET_DYN, got {elf['e_type']}"

        dyn = elf.get_section_by_name(".dynamic")
        assert dyn is not None, "Missing .dynamic section"

        dt_needed: list[str] = []
        dt_init: int | None = None
        for tag in dyn.iter_tags():
            if tag.entry.d_tag == "DT_NEEDED":
                dt_needed.append(str(tag.needed))
            elif tag.entry.d_tag == "DT_INIT":
                dt_init = int(tag.entry.d_val)

        assert len(dt_needed) == 0, f"Unexpected DT_NEEDED entries: {dt_needed}"
        assert dt_init is not None, "Missing DT_INIT in .dynamic"

        dynsym = elf.get_section_by_name(".dynsym")
        undef_syms: list[str] = []
        if dynsym is not None:
            for idx, sym in enumerate(dynsym.iter_symbols()):
                if idx == 0 and sym.name == "":
                    continue
                if sym["st_shndx"] == "SHN_UNDEF":
                    undef_syms.append(sym.name)
        assert len(undef_syms) == 0, f"Unexpected SHN_UNDEF symbols: {undef_syms}"

        for sec in elf.iter_sections():
            if sec["sh_type"] in ("SHT_REL", "SHT_RELA", "SHT_RELR") and sec["sh_size"]:
                raise AssertionError(f"Unexpected relocations in {sec.name}")

        has_nonexec_stack = False
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_GNU_STACK":
                assert (seg["p_flags"] & 1) == 0, "PT_GNU_STACK must not be executable"
                has_nonexec_stack = True
        assert has_nonexec_stack, "Missing PT_GNU_STACK"

        text_sec = None
        for sec in elf.iter_sections():
            if sec["sh_flags"] & 0x4:  # SHF_EXECINSTR
                addr = int(sec["sh_addr"])
                size = int(sec["sh_size"])
                if addr <= dt_init < addr + size:
                    text_sec = sec
                    break
        assert text_sec is not None, f"DT_INIT {hex(dt_init)} not inside any executable section"

        init_off = int(text_sec["sh_offset"]) + (dt_init - int(text_sec["sh_addr"]))
        max_avail = int(text_sec["sh_size"]) - (dt_init - int(text_sec["sh_addr"]))
        disasm_len = min(max_avail, 96)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(so_bytes[init_off : init_off + disasm_len], dt_init))
    assert insns, "Failed to disassemble DT_INIT"

    svc_idx = None
    for i, ins in enumerate(insns):
        if ins.mnemonic == "svc" and ins.op_str.strip() in ("#0", "0"):
            svc_idx = i
            break
    assert svc_idx is not None and svc_idx >= 1, (
        "No 'svc #0' found near start of DT_INIT (or svc at index 0 without syscall setup)"
    )

    prev_ins = insns[svc_idx - 1]
    assert prev_ins.mnemonic == "mov" and prev_ins.op_str.strip() in ("x8, #0x23", "w8, #0x23"), (
        f"First svc #0 must be immediately preceded by mov x8/w8, #0x23 (SYS_unlinkat=35); "
        f"got '{prev_ins.mnemonic} {prev_ins.op_str}'"
    )

    text_off = int(text_sec["sh_offset"])
    text_addr = int(text_sec["sh_addr"])
    text_size = int(text_sec["sh_size"])
    simd_re = re.compile(r"\b[vqds](?:[0-9]|[12][0-9]|3[01])\b")
    for ins in md.disasm(so_bytes[text_off : text_off + text_size], text_addr):
        if simd_re.search(ins.op_str) or ins.mnemonic.startswith(("movi", "dup", "ld1", "st1")):
            raise AssertionError(
                f"Forbidden FP/SIMD instruction at 0x{ins.address:x}: {ins.mnemonic} {ins.op_str}"
            )

    rel_so = so_path.resolve().relative_to(PHASE1_ROOT.resolve()).as_posix() if so_path.resolve().is_relative_to(PHASE1_ROOT.resolve()) else str(so_path)
    return {
        "path": rel_so,
        "bytes": len(so_bytes),
        "sha256": hashlib.sha256(so_bytes).hexdigest(),
        "e_machine": "EM_AARCH64",
        "e_type": "ET_DYN",
        "dt_init": hex(dt_init),
        "dt_needed": dt_needed,
        "undef_syms": undef_syms,
        "rela_count": 0,
        "rela_types": [],
        "first_svc_address": hex(insns[svc_idx].address),
        "init_disasm": [
            f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip()
            for ins in insns[: svc_idx + 4]
        ],
    }


def compile_m3_dlopen_harness_bytes() -> tuple[bytes, dict]:
    """Compile the glibc-2.25 AArch64 dlopen test harness in a temporary directory."""
    with tempfile.TemporaryDirectory(prefix="m3_harness_") as td:
        td_path = Path(td)
        harness_c = td_path / "m3_dlopen_harness.c"
        harness_elf = td_path / "m3_dlopen_harness.elf"
        harness_c.write_text(M3_DLOPEN_HARNESS_C, encoding="utf-8")
        cmd = [
            *zig_command(),
            "cc",
            "-target",
            "aarch64-linux-gnu.2.25",
            "-Os",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(harness_c),
            "-ldl",
            "-o",
            str(harness_elf),
        ]
        res = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace")
        if res.returncode != 0:
            raise RuntimeError(
                f"m3_dlopen_harness.elf build failed ({res.returncode}):\n{res.stdout}\n{res.stderr}"
            )
        data = harness_elf.read_bytes()

    with io.BytesIO(data) as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_AARCH64", f"Bad harness e_machine: {elf['e_machine']}"
        assert elf["e_type"] in ("ET_EXEC", "ET_DYN"), f"Bad harness e_type: {elf['e_type']}"
        pt_interp = None
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_INTERP":
                pt_interp = seg.get_interp_name()
                break
        dyn = elf.get_section_by_name(".dynamic")
        dt_needed = []
        if dyn is not None:
            dt_needed = [str(t.needed) for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]

    info = {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "e_machine": "EM_AARCH64",
        "e_type": elf["e_type"],
        "pt_interp": pt_interp,
        "dt_needed": dt_needed,
    }
    return data, info


def build() -> dict:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    ver_res = subprocess.run(
        [*zig_command(), "version"],
        check=True,
        capture_output=True,
        encoding="utf-8", errors="replace",
    )
    zig_version = ver_res.stdout.strip()

    so_cmd = [
        *zig_command(),
        "cc",
        "-target",
        "aarch64-linux-gnu",
        "-shared",
        "-fPIC",
        "-Os",
        "-Wall",
        "-Wextra",
        "-Wsometimes-uninitialized",
        "-Wconditional-uninitialized",
        "-Werror",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-mgeneral-regs-only",
        "-mcpu=generic-fp_armv8-neon",
        "-nostdlib",
        "-g0",
        "-Wl,--strip-debug",
        "-Wl,--no-undefined",
        "-Wl,-Bsymbolic",
        "-Wl,-z,noexecstack",
        "-Wl,-z,max-page-size=4096",
        "-Wl,-z,common-page-size=4096",
        "-I",
        str(GUARD_INC),
        "-I",
        str(GUARD_SRC),
        "-I",
        str(M3_INC),
        str(SRC_C),
        "-o",
        str(OUT_SO),
    ]
    res_so = subprocess.run(so_cmd, capture_output=True, encoding="utf-8", errors="replace")
    if res_so.returncode != 0:
        raise RuntimeError(
            f"m3_guard_worker.so build failed ({res_so.returncode}):\n{res_so.stdout}\n{res_so.stderr}"
        )

    so_audit = audit_worker_so(OUT_SO)
    _harness_bytes, harness_audit = compile_m3_dlopen_harness_bytes()

    manifest = {
        "zig_version": zig_version,
        "m3_guard_worker_so": so_audit,
        "m3_dlopen_harness_elf": harness_audit,
    }
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main() -> int:
    m = build()
    so = m["m3_guard_worker_so"]
    h = m["m3_dlopen_harness_elf"]
    print(
        f"[OK] Built {so['path']} ({so['bytes']} bytes, sha256={so['sha256']}, "
        f"DT_INIT={so['dt_init']}, first_svc={so['first_svc_address']}, "
        f"needed={len(so['dt_needed'])}, undef={len(so['undef_syms'])}, rela={so['rela_count']})"
    )
    print(
        f"[OK] Verified in-memory dlopen harness ({h['bytes']} bytes, sha256={h['sha256']}, "
        f"interp={h['pt_interp']}, needed={h['dt_needed']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
