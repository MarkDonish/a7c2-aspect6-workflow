#!/usr/bin/env python3
"""macOS-native Sony A7C2 2.01 unmodified vmlinux.bin QEMU runner.

Extracts Sony's real vmlinux.bin (nflasha3) and busybox/mkdosfs/glibc-2.25
runtime (nflasha7), builds a pure-Python SVR4 (070701) cpio initramfs, patches
virt-packed.dts with Sony's high-DDR + iomap layout, and boots Sony's real
Linux 4.9.337-scel+ kernel offline via Homebrew qemu-system-aarch64.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

PHASE1_ROOT = Path(__file__).resolve().parents[2]
GUARD_DIR = PHASE1_ROOT / "guard"
DATA_ROOT = PHASE1_ROOT / os.environ.get("ASPECT6_DATA_ROOT", ".")
PART_DIR = DATA_ROOT / "extracted/fdat_tar/0700_part_image/dev"
KEMCO_TXT = DATA_ROOT / "extracted/fdat_tar/0800_appli/setting/kemco.txt"
CACHE_DIR = GUARD_DIR / "build/qemu_cache"
BASE_DTS = os.environ.get("ASPECT6_VIRT_DTS")
SHIM_ELF = GUARD_DIR / "build/bootin_shim.elf"

EXPECTED_VMLINUX_SHA256 = "620a6a3c2b4f09a3696f2fbf06bab98b49be5eaad6bdb366a1f33319fcb6e9d2"
QEMU_BIN = Path(shutil.which("qemu-system-aarch64") or "qemu-system-aarch64")
DTC_BIN = Path(shutil.which("dtc") or "dtc")

sys.path.insert(0, str(PHASE1_ROOT / "scripts"))
from extract_targets import OFFICIAL_PARTITIONS, Ext2Reader, FatReader  # noqa: E402


@dataclass
class CpioEntry:
    path: str  # relative to archive root without leading '/'
    mode: int
    data: bytes = b""
    rdevmajor: int = 0
    rdevminor: int = 0
    mtime: int = 0


@dataclass
class QemuBootResult:
    returncode: int
    log: str
    saw_power_down: bool
    saw_restarting_system: bool
    timed_out: bool


def ensure_sony_assets() -> tuple[Path, dict[str, bytes]]:
    """Extract and cache Sony vmlinux.bin and minimal nflasha7 BusyBox/mkdosfs runtime."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    vmlinux_cache = CACHE_DIR / "sony_vmlinux.bin"
    if not vmlinux_cache.exists() or hashlib.sha256(vmlinux_cache.read_bytes()).hexdigest() != EXPECTED_VMLINUX_SHA256:
        with FatReader(PART_DIR / "nflasha3", OFFICIAL_PARTITIONS["nflasha3"]) as fs3:
            w3 = fs3.walk()
            vmlinux_bytes = fs3.read_file(w3["/vmlinux.bin"])
        actual = hashlib.sha256(vmlinux_bytes).hexdigest()
        if actual != EXPECTED_VMLINUX_SHA256:
            raise RuntimeError(f"vmlinux.bin hash mismatch: {actual}")
        vmlinux_cache.write_bytes(vmlinux_bytes)

    rt_files = {}
    wanted = [
        "/bin/busybox",
        "/sbin/mkdosfs",
        "/lib/ld-2.25.so",
        "/lib/libc-2.25.so",
        "/lib/libcrypt-2.25.so",
    ]
    runtime_image = PART_DIR / "nflasha7"
    with Ext2Reader(runtime_image, OFFICIAL_PARTITIONS["nflasha7"]) as a7:
        w7 = a7.walk()
        for p in wanted:
            rt_files[p] = a7.read_file_bytes(a7.read_inode(w7[p]["ino"]))
    return vmlinux_cache, rt_files


def build_cpio_newc(entries: list[CpioEntry]) -> bytes:
    """Build a standard Linux initramfs SVR4 CRC-less (070701) cpio archive."""
    out = bytearray()
    ino = 1

    def pad4(length: int) -> bytes:
        rem = length & 3
        return b"\x00" * ((4 - rem) & 3)

    for ent in entries:
        name_bytes = ent.path.lstrip("/").encode("utf-8") + b"\x00"
        filesize = len(ent.data)
        hdr = (
            f"070701"
            f"{ino:08x}"
            f"{ent.mode:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{1:08x}"
            f"{ent.mtime:08x}"
            f"{filesize:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{ent.rdevmajor:08x}"
            f"{ent.rdevminor:08x}"
            f"{len(name_bytes):08x}"
            f"{0:08x}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(name_bytes)
        out.extend(pad4(len(hdr) + len(name_bytes)))
        if filesize:
            out.extend(ent.data)
            out.extend(pad4(filesize))
        ino += 1

    trailer_name = b"TRAILER!!!\x00"
    trailer_hdr = f"070701{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(trailer_name):08x}{0:08x}".encode(
        "ascii"
    )
    out.extend(trailer_hdr)
    out.extend(trailer_name)
    out.extend(pad4(len(trailer_hdr) + len(trailer_name)))
    rem512 = len(out) & 511
    if rem512:
        out.extend(b"\x00" * (512 - rem512))
    return bytes(out)


def build_bootargs(initrd_bytes_len: int) -> str:
    memrsv_tokens = [
        line.strip()
        for line in KEMCO_TXT.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.startswith("memrsv=") and "tmonitor." not in line
    ]
    image_kib = (initrd_bytes_len + 1023) // 1024
    parts = [
        "console=ttyAMA0",
        "earlycon=pl011,0x09000000",
        "loglevel=8",
        "root=/dev/ram0",
        f"ramdisk_size={max(4096, image_kib)}",
        "rdinit=/init",
        *memrsv_tokens,
        "initcall_debug",
        "initcall_blacklist=__boottime___udif_init_udif_hwtimer,__boottime___udif_init_udif_wdt,__boottime___udif_init_udif_fusb_otg,__boottime___udif_init_udif_pcie,__boottime___udif_init_udif_ddrc,__boottime___udif_init_pcidma,__boottime_sony_usb_init",
    ]
    return " ".join(parts)


def _base_dts() -> str:
    if BASE_DTS:
        return (DATA_ROOT / BASE_DTS).read_text(encoding="utf-8")

    # Dump the local emulated board without booting a kernel. Placeholder images
    # cause QEMU to emit the chosen-node initrd and bootargs properties we replace.
    with tempfile.TemporaryDirectory(prefix="aspect6_board_") as td:
        here = Path(td)
        stub = here / "placeholder.img"
        stub.write_bytes(bytes(4096))
        dtb = here / "board.dtb"
        subprocess.run([
            str(QEMU_BIN), "-accel", "tcg", "-machine",
            f"virt,secure=off,dtb-randomness=off,dumpdtb={dtb}", "-cpu", "cortex-a35",
            "-smp", "1", "-m", "4096", "-nodefaults", "-display", "none", "-monitor",
            "none", "-serial", "none", "-nic", "none", "-kernel", str(stub),
            "-initrd", str(stub), "-append", "init=/bin/sh",
        ], check=True, capture_output=True, timeout=15)
        result = subprocess.run([str(DTC_BIN), "-q", "-I", "dtb", "-O", "dts", str(dtb)],
                                check=True, capture_output=True, text=True, timeout=15)
        return result.stdout


def build_patched_dtb(initrd_len: int, out_dtb: Path, extra_bootargs: str = "") -> tuple[Path, str]:
    dts = _base_dts()
    bootargs = build_bootargs(initrd_len)
    if extra_bootargs:
        bootargs = f"{bootargs} {extra_bootargs}"
    initrd_start = 0x440000000
    initrd_end = initrd_start + initrd_len

    memreserve_block = (
        "/dts-v1/;\n\n"
        "/memreserve/ 0x0000000404000000 0x0000000000400000;\n"
        "/memreserve/ 0x0000000405000000 0x0000000000800000;\n"
        "/memreserve/ 0x0000000410268000 0x000000000007c000;\n"
    )
    dts = dts.replace("/dts-v1/;\n", memreserve_block, 1)

    dts = re.sub(
        r"(memory@40000000\s*\{\s*reg\s*=\s*)<[^>]+>;",
        r"\1<0x04 0x00000000 0x01 0x40000000>;",
        dts,
        count=1,
    )

    hi_s, lo_s = (initrd_start >> 32) & 0xFFFFFFFF, initrd_start & 0xFFFFFFFF
    hi_e, lo_e = (initrd_end >> 32) & 0xFFFFFFFF, initrd_end & 0xFFFFFFFF
    dts = re.sub(
        r"linux,initrd-start\s*=\s*<[^>]+>;",
        f"linux,initrd-start = <0x{hi_s:08x} 0x{lo_s:08x}>;",
        dts,
        count=1,
    )
    dts = re.sub(
        r"linux,initrd-end\s*=\s*<[^>]+>;",
        f"linux,initrd-end = <0x{hi_e:08x} 0x{lo_e:08x}>;",
        dts,
        count=1,
    )
    esc_bootargs = bootargs.replace("\\", "\\\\").replace('"', '\\"')
    dts = re.sub(
        r'bootargs\s*=\s*"[^"]*";',
        f'bootargs = "{esc_bootargs}";',
        dts,
        count=1,
    )

    sony_nodes = """
\tsony-gic-alias {
\t\tdevice_type = "iomap";
\t\tphys = <0x00000000 0x08000000>;
\t\tvirt = <0xffffffff 0xf13a1000>;
\t\tsize = <0x00000000 0x00001000>;
\t\tmemtype = <0x00000001>;
\t};

\tsony-register-backing {
\t\tdevice_type = "iomap";
\t\tphys = <0x00000000 0xf101d000>;
\t\tvirt = <0xffffffff 0xf101d000>;
\t\tsize = <0x00000000 0x00020000>;
\t\tmemtype = <0x00000001>;
\t};

\tsony-scu-map {
\t\tdevice_type = "iomap";
\t\tphys = <0x00000000 0xf1388000>;
\t\tvirt = <0xffffffff 0xf1388000>;
\t\tsize = <0x00000000 0x00002000>;
\t\tmemtype = <0x00000001>;
\t};
};
"""
    last_brace = dts.rfind("};")
    if last_brace == -1:
        raise RuntimeError("Malformed virt-packed.dts")
    dts = dts[:last_brace] + sony_nodes

    out_dts = out_dtb.with_suffix(".dts")
    out_dts.write_text(dts, encoding="utf-8")
    dtc = shutil.which("dtc") or str(DTC_BIN)
    res = subprocess.run([dtc, "-q", "-I", "dts", "-O", "dtb", "-o", str(out_dtb), str(out_dts)], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"dtc failed: {res.stderr}")
    return out_dtb, bootargs


def build_base_entries(
    rt_files: dict[str, bytes],
    init_script: str,
    shim_elf: bytes | None = None,
    extra_files: list[tuple[str, bytes, int]] | None = None,
) -> list[CpioEntry]:
    S_IFDIR = 0o040000
    S_IFREG = 0o100000
    S_IFLNK = 0o120000
    S_IFCHR = 0o020000

    entries: list[CpioEntry] = []
    seen_dirs: set[str] = set()

    def add_dir(d: str) -> None:
        d = d.strip("/")
        if not d:
            return
        cur = ""
        for part in d.split("/"):
            cur = f"{cur}/{part}" if cur else part
            if cur not in seen_dirs:
                seen_dirs.add(cur)
                entries.append(CpioEntry(cur, S_IFDIR | 0o755))

    for d in ("bin", "sbin", "lib", "dev", "proc", "sys", "tmp", "usr", "usr/bin", "usr/lib", "usr/share/app", "setting", "cp", "system", "extra"):
        add_dir(d)

    entries.extend([
        CpioEntry("dev/console", S_IFCHR | 0o600, rdevmajor=5, rdevminor=1),
        CpioEntry("dev/null", S_IFCHR | 0o666, rdevmajor=1, rdevminor=3),
        CpioEntry("dev/ttyAMA0", S_IFCHR | 0o600, rdevmajor=204, rdevminor=64),
        CpioEntry("bin/busybox", S_IFREG | 0o755, rt_files["/bin/busybox"]),
        CpioEntry("sbin/mkdosfs", S_IFREG | 0o755, rt_files["/sbin/mkdosfs"]),
    ])
    for applet in (
        "sh", "ash", "mount", "umount", "mkdir", "cp", "mv", "rm", "cat", "ls",
        "chmod", "md5sum", "cmp", "grep", "sleep", "sync", "dd", "mknod", "wc", "touch",
    ):
        entries.append(CpioEntry(f"bin/{applet}", S_IFLNK | 0o777, b"busybox"))
    entries.extend([
        CpioEntry("sbin/poweroff", S_IFLNK | 0o777, b"../bin/busybox"),
        CpioEntry("sbin/reboot", S_IFLNK | 0o777, b"../bin/busybox"),
        CpioEntry("lib/ld-2.25.so", S_IFREG | 0o755, rt_files["/lib/ld-2.25.so"]),
        CpioEntry("lib/ld-linux-aarch64.so.1", S_IFLNK | 0o777, b"ld-2.25.so"),
        CpioEntry("lib/libc-2.25.so", S_IFREG | 0o755, rt_files["/lib/libc-2.25.so"]),
        CpioEntry("lib/libc.so.6", S_IFLNK | 0o777, b"libc-2.25.so"),
        CpioEntry("lib/libcrypt-2.25.so", S_IFREG | 0o755, rt_files["/lib/libcrypt-2.25.so"]),
        CpioEntry("lib/libcrypt.so.1", S_IFLNK | 0o777, b"libcrypt-2.25.so"),
        CpioEntry("init", S_IFREG | 0o755, init_script.encode("utf-8")),
    ])
    if shim_elf is not None:
        entries.append(CpioEntry("staging_shim.elf", S_IFREG | 0o755, shim_elf))
    for path, content, mode in extra_files or []:
        rel = path.lstrip("/")
        if "/" in rel:
            add_dir(rel.rsplit("/", 1)[0])
        entries.append(CpioEntry(rel, S_IFREG | mode, content))
    return entries


def run_qemu_process(
    cmd: list[str],
    timeout_sec: float = 45.0,
    *,
    stop_on_restart_banner: bool = False,
) -> QemuBootResult:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)

    lines: list[str] = []
    pending = bytearray()
    saw_power_down = False
    saw_restarting = False
    timed_out = False
    deadline = time.monotonic() + timeout_sec

    def _consume_line(raw: bytes) -> bool:
        nonlocal saw_power_down, saw_restarting
        line = raw.decode("utf-8", errors="replace")
        lines.append(line)
        if "reboot: Power down" in line:
            saw_power_down = True
        if "reboot: Restarting system" in line:
            saw_restarting = True
            if stop_on_restart_banner:
                return True
        return False

    stop_requested = False
    try:
        while not stop_requested:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                continue

            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue

            if not chunk:
                if pending:
                    _consume_line(bytes(pending))
                    pending.clear()
                break

            pending.extend(chunk)
            while True:
                nl = pending.find(b"\n")
                if nl == -1:
                    break
                raw_line = bytes(pending[: nl + 1])
                del pending[: nl + 1]
                if _consume_line(raw_line):
                    stop_requested = True
                    break

        if timed_out:
            proc.kill()
            rc = proc.wait(timeout=5)
        elif stop_requested:
            try:
                rc = proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    rc = proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    rc = proc.wait(timeout=5)
        else:
            remaining = max(0.05, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.kill()
                rc = proc.wait(timeout=5)
    finally:
        try:
            sel.close()
        finally:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    return QemuBootResult(
        returncode=rc,
        log="".join(lines),
        saw_power_down=saw_power_down,
        saw_restarting_system=saw_restarting,
        timed_out=timed_out,
    )


def boot_sony_kernel(
    init_script: str,
    extra_files: list[tuple[str, bytes, int]] | None = None,
    include_shim: bool = True,
    timeout_sec: int = 35,
    stop_on_restart_banner: bool = True,
    extra_bootargs: str = "",
) -> QemuBootResult:
    qemu = shutil.which("qemu-system-aarch64") or str(QEMU_BIN)
    if not Path(qemu).exists():
        raise FileNotFoundError(f"Missing qemu-system-aarch64 at {qemu}")
    vmlinux_path, rt_files = ensure_sony_assets()
    shim_bytes = SHIM_ELF.read_bytes() if include_shim else None

    with tempfile.TemporaryDirectory(prefix="a7c2_qemu_") as td:
        td_path = Path(td)
        cpio_bytes = build_cpio_newc(build_base_entries(rt_files, init_script, shim_bytes, extra_files))
        initrd_path = td_path / "initramfs.cpio"
        initrd_path.write_bytes(cpio_bytes)

        dtb_path, bootargs = build_patched_dtb(len(cpio_bytes), td_path / "virt.dtb", extra_bootargs=extra_bootargs)

        cmd = [
            qemu,
            "-machine",
            "virt,secure=off",
            "-cpu",
            "cortex-a35",
            "-smp",
            "1",
            "-m",
            "24576",
            "-nodefaults",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-nic",
            "none",
            "-no-reboot",
            "-device",
            f"loader,file={dtb_path},addr=0x400002000",
            "-device",
            f"loader,file={vmlinux_path},addr=0x400080000,force-raw=on",
            "-device",
            f"loader,file={initrd_path},addr=0x440000000,force-raw=on",
            "-device",
            "loader,addr=0x400080000,cpu-num=0",
            "-kernel",
            str(vmlinux_path),
            "-initrd",
            str(initrd_path),
            "-append",
            bootargs,
        ]

        return run_qemu_process(
            cmd,
            timeout_sec=float(timeout_sec),
            stop_on_restart_banner=stop_on_restart_banner,
        )


def smoke_test() -> int:
    init_sh = """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
echo "SMOKE_UNAME=$(/bin/busybox uname -a)"
echo "SMOKE_FS_START"
cat /proc/filesystems
echo "SMOKE_FS_END"
echo "SMOKE_DEVS_START"
cat /proc/devices
echo "SMOKE_DEVS_END"
echo "SMOKE_SYS_POWER=$(ls /sys/power 2>&1)"
echo "SMOKE_DONE"
poweroff -f
"""
    res = boot_sony_kernel(init_sh, include_shim=False, timeout_sec=35)
    print(f"=== QEMU rc={res.returncode}, power_down={res.saw_power_down}, timeout={res.timed_out} ===")
    print(res.log)
    return 0 if ("SMOKE_DONE" in res.log and res.saw_power_down and res.returncode == 0 and not res.timed_out) else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Sony A7C2 vmlinux.bin in macOS QEMU")
    ap.add_argument("--smoke", action="store_true", help="Run smoke boot printing uname & /proc/filesystems")
    args = ap.parse_args()
    if args.smoke:
        return smoke_test()
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
