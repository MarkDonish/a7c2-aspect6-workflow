#!/usr/bin/env python3
"""Build and ELF/Capstone-audit Gate 1 read-only libJit.so probe & dlopen test harness."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

GATE1_DIR = Path(__file__).resolve().parent.parent
GUARD_DIR = GATE1_DIR.parent
PHASE1_ROOT = GUARD_DIR.parent
_LOCAL_VENV = PHASE1_ROOT / ".venv/bin/python"
VENV_PY = _LOCAL_VENV if _LOCAL_VENV.exists() else Path(sys.executable)

SRC_C = GATE1_DIR / "src/gate1_probe_jit.c"
GATE1_INC = GATE1_DIR / "include"
GUARD_SRC = GUARD_DIR / "src"
BUILD_DIR = GATE1_DIR / "build"
OUT_SO = BUILD_DIR / "gate1_probe.so"
OUT_HARNESS = BUILD_DIR / "dlopen_harness.elf"
MANIFEST_JSON = BUILD_DIR / "gate1_build_manifest.json"

MAX_SO_BYTES = 32768
R_AARCH64_RELATIVE = 1027

DLOPEN_HARNESS_C = r"""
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
static const char *REPORT_PATH = "/tmp/jiritsu/a7c2_gate1.report";

int main(void) {
    void *h = dlopen(JIT_PATH, RTLD_LAZY);
    if (!h) {
        fprintf(stderr, "DLOPEN_ERR=%s\n", dlerror());
        return 1;
    }
    printf("DLOPEN_OK=1\n");

    int crc = dlclose(h);
    if (crc != 0) {
        fprintf(stderr, "DLCLOSE_ERR=%d (%s)\n", crc, dlerror());
        return 2;
    }
    printf("DLCLOSE_OK=1\n");

    int acc = access(JIT_PATH, F_OK);
    int unlinked = (acc != 0 && errno == ENOENT) ? 1 : 0;
    printf("UNLINKED_IMMEDIATELY=%d\n", unlinked);
    if (!unlinked) {
        fprintf(stderr, "ERR_LIBJIT_STILL_EXISTS access=%d errno=%d\n", acc, errno);
        return 3;
    }

    int fd = -1;
    for (int i = 0; i < 250; i++) {
        fd = open(REPORT_PATH, O_RDONLY);
        if (fd >= 0) {
            break;
        }
        struct timespec ts = {0, 20000000L}; /* 20 ms */
        nanosleep(&ts, NULL);
    }
    if (fd < 0) {
        fprintf(stderr, "ERR_REPORT_TIMEOUT errno=%d\n", errno);
        return 4;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > (off_t)(4 * 1024 * 1024)) {
        fprintf(stderr, "ERR_REPORT_STAT size=%lld\n", (long long)st.st_size);
        close(fd);
        return 5;
    }

    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) {
        fprintf(stderr, "ERR_OOM\n");
        close(fd);
        return 6;
    }

    size_t got = 0;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "ERR_READ errno=%d\n", errno);
            free(buf);
            close(fd);
            return 7;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);

    if (got != sz) {
        fprintf(stderr, "ERR_SHORT_READ got=%zu expected=%zu\n", got, sz);
        free(buf);
        return 8;
    }

    printf("REPORT_BYTES=%zu\n", got);
    printf("REPORT_HEX_BEGIN\n");
    for (size_t i = 0; i < got; i++) {
        printf("%02x", buf[i]);
    }
    printf("\nREPORT_HEX_END\n");
    fflush(stdout);
    free(buf);
    return 0;
}
"""


def _audit_probe_so(so_path: Path) -> dict:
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

        rela_types: list[int] = []
        for sec in elf.iter_sections():
            if sec["sh_type"] == "SHT_REL":
                raise AssertionError(f"Unexpected SHT_REL section: {sec.name}")
            if sec["sh_type"] == "SHT_RELA":
                for rel in sec.iter_relocations():
                    rtype = int(rel["r_info_type"])
                    rsym = int(rel["r_info_sym"])
                    if rtype != R_AARCH64_RELATIVE or rsym != 0:
                        raise AssertionError(
                            f"Forbidden relocation in {sec.name}: type={rtype} sym={rsym}"
                        )
                    rela_types.append(rtype)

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
        "rela_count": len(rela_types),
        "rela_types": sorted(set(rela_types)),
        "first_svc_address": hex(insns[svc_idx].address),
        "init_disasm": [
            f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip()
            for ins in insns[: svc_idx + 4]
        ],
    }


def _audit_harness(elf_path: Path) -> dict:
    data = elf_path.read_bytes()
    with elf_path.open("rb") as f:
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

    rel_elf = elf_path.resolve().relative_to(PHASE1_ROOT.resolve()).as_posix() if elf_path.resolve().is_relative_to(PHASE1_ROOT.resolve()) else str(elf_path)
    return {
        "path": rel_elf,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "e_machine": elf["e_machine"],
        "e_type": elf["e_type"],
        "pt_interp": pt_interp,
        "dt_needed": dt_needed,
    }


def build() -> dict:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    ver_res = subprocess.run(
        [str(VENV_PY), "-m", "ziglang", "version"],
        check=True,
        capture_output=True,
        text=True,
    )
    zig_version = ver_res.stdout.strip()

    so_cmd = [
        str(VENV_PY),
        "-m",
        "ziglang",
        "cc",
        "-target",
        "aarch64-linux-gnu",
        "-shared",
        "-fPIC",
        "-Os",
        "-Wall",
        "-Wextra",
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
        str(GUARD_SRC),
        "-I",
        str(GATE1_INC),
        str(SRC_C),
        "-o",
        str(OUT_SO),
    ]
    res_so = subprocess.run(so_cmd, capture_output=True, text=True)
    if res_so.returncode != 0:
        raise RuntimeError(
            f"gate1_probe.so build failed ({res_so.returncode}):\n{res_so.stdout}\n{res_so.stderr}"
        )

    so_audit = _audit_probe_so(OUT_SO)

    with tempfile.TemporaryDirectory(prefix="gate1_harness_") as td:
        harness_c = Path(td) / "dlopen_harness.c"
        harness_c.write_text(DLOPEN_HARNESS_C, encoding="utf-8")
        harness_cmd = [
            str(VENV_PY),
            "-m",
            "ziglang",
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
            str(OUT_HARNESS),
        ]
        res_h = subprocess.run(harness_cmd, capture_output=True, text=True)
        if res_h.returncode != 0:
            raise RuntimeError(
                f"dlopen_harness.elf build failed ({res_h.returncode}):\n{res_h.stdout}\n{res_h.stderr}"
            )

    harness_audit = _audit_harness(OUT_HARNESS)

    manifest = {
        "zig_version": zig_version,
        "gate1_probe_so": so_audit,
        "dlopen_harness_elf": harness_audit,
    }
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    m = build()
    so = m["gate1_probe_so"]
    h = m["dlopen_harness_elf"]
    print(
        f"[OK] Built {so['path']} ({so['bytes']} bytes, sha256={so['sha256']}, "
        f"DT_INIT={so['dt_init']}, first_svc={so['first_svc_address']}, "
        f"needed={len(so['dt_needed'])}, undef={len(so['undef_syms'])}, rela={so['rela_count']})"
    )
    print(
        f"[OK] Built {h['path']} ({h['bytes']} bytes, sha256={h['sha256']}, "
        f"interp={h['pt_interp']}, needed={h['dt_needed']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
