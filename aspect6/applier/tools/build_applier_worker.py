#!/usr/bin/env python3
"""Build and ELF/Capstone-audit Aspect6 Forward Surgical Applier worker (libJit.so)."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

TOOLS_DIR = Path(__file__).resolve().parent
APPLIER_DIR = TOOLS_DIR.parent
ASPECT6_DIR = APPLIER_DIR.parent
PHASE1_ROOT = ASPECT6_DIR.parent
GUARD_DIR = PHASE1_ROOT / "guard"
_LOCAL_VENV = PHASE1_ROOT / ".venv/bin/python"
VENV_PY = _LOCAL_VENV if _LOCAL_VENV.exists() else Path(sys.executable)

M3_TOOLS_DIR = GUARD_DIR / "m3/tools"
if str(M3_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(M3_TOOLS_DIR))
import build_m3_worker as bm3  # noqa: E402

SRC_C = APPLIER_DIR / "src/aspect6_apply_worker_jit.c"
A6_INC = APPLIER_DIR / "include"
GUARD_INC = GUARD_DIR / "include"
GUARD_SRC = GUARD_DIR / "src"
BUILD_DIR = APPLIER_DIR / "build"
OUT_SO = BUILD_DIR / "aspect6_apply_worker.so"
MANIFEST_JSON = BUILD_DIR / "applier_build_manifest.json"

A6_DLOPEN_HARNESS_C = r"""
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
static const char *RES_PATH = "/tmp/jiritsu/a7c2_a6.res";

int main(int argc, char **argv) {
    const char *tag = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : "A6";
    void *h = dlopen(JIT_PATH, RTLD_LAZY);
    if (!h) {
        fprintf(stderr, "[%s] DLOPEN_ERR=%s\n", tag, dlerror());
        return 1;
    }
    if (dlclose(h) != 0) {
        fprintf(stderr, "[%s] DLCLOSE_ERR=%s\n", tag, dlerror());
        return 2;
    }
    int acc = access(JIT_PATH, F_OK);
    int unlinked = (acc != 0 && errno == ENOENT) ? 1 : 0;
    printf("[%s] UNLINKED_IMMEDIATELY=%d\n", tag, unlinked);
    if (!unlinked) {
        fprintf(stderr, "[%s] ERR_LIBJIT_STILL_EXISTS access=%d errno=%d\n", tag, acc, errno);
        return 3;
    }

    int fd = -1;
    for (int i = 0; i < 3000; i++) {
        fd = open(RES_PATH, O_RDONLY);
        if (fd >= 0) break;
        struct timespec ts = {0, 20000000L}; /* 20 ms -> up to 60 s */
        nanosleep(&ts, NULL);
    }
    if (fd < 0) {
        fprintf(stderr, "[%s] ERR_RES_TIMEOUT errno=%d\n", tag, errno);
        return 4;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size != 228) {
        fprintf(stderr, "[%s] ERR_RES_STAT size=%lld\n", tag, (long long)st.st_size);
        close(fd);
        return 5;
    }
    uint8_t buf[228];
    size_t got = 0;
    while (got < sizeof(buf)) {
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 6;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != sizeof(buf)) return 7;
    printf("A6_RES_HEX_%s=", tag);
    for (size_t i = 0; i < sizeof(buf); i++) printf("%02x", buf[i]);
    printf("\n");
    fflush(stdout);
    return 0;
}
"""


def compile_a6_dlopen_harness_bytes() -> tuple[bytes, dict]:
    with tempfile.TemporaryDirectory(prefix="a6_harness_") as td:
        td_path = Path(td)
        hc = td_path / "a6_dlopen_harness.c"
        he = td_path / "a6_dlopen_harness.elf"
        hc.write_text(A6_DLOPEN_HARNESS_C, encoding="utf-8")
        cmd = [
            str(VENV_PY), "-m", "ziglang", "cc",
            "-target", "aarch64-linux-gnu.2.25",
            "-Os", "-Wall", "-Wextra", "-Werror",
            str(hc), "-ldl", "-o", str(he),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"a6_dlopen_harness build failed:\n{res.stdout}\n{res.stderr}")
        data = he.read_bytes()
    with io.BytesIO(data) as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_AARCH64"
    return data, {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def build() -> dict:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    ver_res = subprocess.run(
        [str(VENV_PY), "-m", "ziglang", "version"], check=True, capture_output=True, text=True
    )
    zig_version = ver_res.stdout.strip()
    so_cmd = [
        str(VENV_PY), "-m", "ziglang", "cc",
        "-target", "aarch64-linux-musl",
        "-shared", "-fPIC", "-Os",
        "-Wall", "-Wextra", "-Wsometimes-uninitialized", "-Wconditional-uninitialized", "-Werror",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-mgeneral-regs-only", "-mcpu=generic-fp_armv8-neon",
        "-nostdlib", "-g0",
        "-Wl,--strip-debug", "-Wl,--no-undefined", "-Wl,-Bsymbolic",
        "-Wl,-z,noexecstack", "-Wl,-z,max-page-size=4096", "-Wl,-z,common-page-size=4096",
        "-I", str(GUARD_INC),
        "-I", str(GUARD_SRC),
        "-I", str(A6_INC),
        str(SRC_C),
        "-o", str(OUT_SO),
    ]
    res_so = subprocess.run(so_cmd, capture_output=True, text=True)
    if res_so.returncode != 0:
        raise RuntimeError(f"aspect6_apply_worker.so build failed:\n{res_so.stdout}\n{res_so.stderr}")

    so_audit = bm3.audit_worker_so(OUT_SO)
    _h_bytes, harness_audit = compile_a6_dlopen_harness_bytes()
    manifest = {
        "zig_version": zig_version,
        "aspect6_apply_worker_so": so_audit,
        "a6_dlopen_harness_elf": harness_audit,
    }
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    m = build()
    so = m["aspect6_apply_worker_so"]
    print(
        f"[OK] Built {so['path']} ({so['bytes']} bytes, sha256={so['sha256']}, "
        f"DT_INIT={so['dt_init']}, first_svc={so['first_svc_address']}, "
        f"needed={len(so['dt_needed'])}, undef={len(so['undef_syms'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
