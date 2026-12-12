"""Offline ELF audit & real Sony A7C2 2.01 kernel (4.9.337-scel+) QEMU tests for Gate 1 probe."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import pytest

GATE1_DIR = Path(__file__).resolve().parent.parent
GUARD_DIR = GATE1_DIR.parent
PHASE1_ROOT = GUARD_DIR.parent
SCRIPTS_DIR = PHASE1_ROOT / "scripts"

sys.path.insert(0, str(GUARD_DIR / "tools"))
sys.path.insert(0, str(GATE1_DIR / "tools"))
sys.path.insert(0, str(SCRIPTS_DIR))

from extract_targets import Ext2Reader  # noqa: E402
import build_gate1_probe as bg1  # noqa: E402
import parse_gate1_report as pg1  # noqa: E402
import run_sony_kernel_qemu as rk  # noqa: E402
from run_sony_kernel_qemu import (  # noqa: E402
    CpioEntry,
    PART_DIR,
    boot_sony_kernel,
    build_base_entries,
    build_cpio_newc,
    build_patched_dtb,
    ensure_sony_assets,
)


def _extract_libdl_from_nflasha7() -> bytes:
    with Ext2Reader(PART_DIR / "nflasha7") as a7:
        w7 = a7.walk()
        return a7.read_file_bytes(a7.read_inode(w7["/lib/libdl-2.25.so"]["ino"]))


def _boot_sony_kernel_with_libdl(
    init_script: str,
    extra_files: list[tuple[str, bytes, int]],
    timeout_sec: int = 40,
) -> rk.QemuBootResult:
    assert callable(boot_sony_kernel)
    qemu = rk.shutil.which("qemu-system-aarch64") or str(rk.QEMU_BIN)
    if not Path(qemu).exists():
        raise FileNotFoundError(f"Missing qemu-system-aarch64 at {qemu}")

    vmlinux_path, rt_files = ensure_sony_assets()
    libdl_bytes = _extract_libdl_from_nflasha7()

    entries = build_base_entries(rt_files, init_script, shim_elf=None, extra_files=extra_files)
    S_IFREG = 0o100000
    S_IFLNK = 0o120000
    entries.append(CpioEntry("lib/libdl-2.25.so", S_IFREG | 0o755, libdl_bytes))
    entries.append(CpioEntry("lib/libdl.so.2", S_IFLNK | 0o777, b"libdl-2.25.so"))

    cpio_bytes = build_cpio_newc(entries)

    with tempfile.TemporaryDirectory(prefix="a7c2_gate1_qemu_") as td:
        td_path = Path(td)
        initrd_path = td_path / "initramfs.cpio"
        initrd_path.write_bytes(cpio_bytes)
        dtb_path, bootargs = build_patched_dtb(len(cpio_bytes), td_path / "virt.dtb")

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

        return rk.run_qemu_process(cmd, timeout_sec=float(timeout_sec))


def _extract_report_bytes(log: str) -> bytes:
    m = re.search(r"REPORT_HEX_BEGIN\s+([0-9a-fA-F]+)\s+REPORT_HEX_END", log)
    assert m is not None, f"Missing REPORT_HEX_BEGIN..END in log:\n{log[-2000:]}"
    return bytes.fromhex(m.group(1))


@pytest.fixture(scope="module")
def built_gate1() -> dict:
    assert rk.QEMU_BIN.exists(), f"Missing {rk.QEMU_BIN}"
    assert rk.DTC_BIN.exists(), f"Missing {rk.DTC_BIN}"
    manifest = bg1.build()
    assert manifest["gate1_probe_so"]["bytes"] <= 32768
    assert manifest["gate1_probe_so"]["dt_needed"] == []
    assert manifest["gate1_probe_so"]["undef_syms"] == []
    assert manifest["gate1_probe_so"]["rela_count"] == 0
    return manifest


@pytest.fixture(scope="module")
def qemu_probe_run(built_gate1: dict) -> tuple[bytes, bytes, dict[str, bytes], str]:
    nonce = os.urandom(8).hex().encode("ascii")
    assert len(nonce) == 16

    targets: dict[str, bytes] = {
        "/usr/bin/bootin.elf": b"\x7fELF_MOCK_BOOTIN_" + b"B" * 4096,
        "/usr/lib/appFw.so": b"\x7fELF_MOCK_APPFW_" + bytes((i * 17) & 0xFF for i in range(65536)),
        "/usr/lib/libmpr.so": b"\x7fELF_MOCK_LIBMPR_" + bytes((i * 29) & 0xFF for i in range(12345)),
        "/system/av-cam.bin": b"MOCK_AVCAM_HDR_" + bytes((i * 41) & 0xFF for i in range(32768)),
        "/cp/cpapp-b.bin": b"MOCK_CPAPP_HDR_" + bytes((i * 53) & 0xFF for i in range(8192)),
        "/usr/share/app/image_00_32_IPSX.uxc": b"UXC_MOCK_32_IPSX_" + bytes((i * 7) & 0xFF for i in range(16384)),
    }
    aux_bins = {
        "/usr/bin/bootin.real.elf": b"#!/bin/busybox sh\necho REAL_BOOTIN\n",
        "/usr/bin/sen.elf": b"#!/bin/busybox sh\nsleep 15\n",
        "/usr/bin/gpioctrl.elf": b"MOCK_GPIOCTRL",
        "/usr/bin/up.sh": b"#!/bin/busybox sh\necho UP\n",
    }

    mmca2_sb = bytearray(2048)
    mmca2_sb[1080] = 0x53
    mmca2_sb[1081] = 0xEF

    dmode_bytes = b"normal\n"
    probe_so_path = Path(built_gate1["gate1_probe_so"]["path"])
    if not probe_so_path.is_absolute():
        probe_so_path = PHASE1_ROOT / probe_so_path
    harness_path = Path(built_gate1["dlopen_harness_elf"]["path"])
    if not harness_path.is_absolute():
        harness_path = PHASE1_ROOT / harness_path
    probe_so_bytes = probe_so_path.read_bytes()
    harness_bytes = harness_path.read_bytes()

    extra_files: list[tuple[str, bytes, int]] = [
        ("sbin/dlopen_harness.elf", harness_bytes, 0o755),
        ("extra/libJit.so", probe_so_bytes, 0o755),
        ("extra/a7c2_gate1.nonce", nonce, 0o644),
        ("extra/mmca2_sb.bin", bytes(mmca2_sb), 0o644),
        ("extra/dmode.bin", dmode_bytes, 0o644),
        ("extra/bootin.elf", targets["/usr/bin/bootin.elf"], 0o755),
        ("extra/appFw.so", targets["/usr/lib/appFw.so"], 0o644),
        ("extra/libmpr.so", targets["/usr/lib/libmpr.so"], 0o644),
        ("extra/av-cam.bin", targets["/system/av-cam.bin"], 0o644),
        ("extra/cpapp-b.bin", targets["/cp/cpapp-b.bin"], 0o644),
        ("extra/image_00_32_IPSX.uxc", targets["/usr/share/app/image_00_32_IPSX.uxc"], 0o644),
        ("extra/bootin.real.elf", aux_bins["/usr/bin/bootin.real.elf"], 0o755),
        ("extra/sen.elf", aux_bins["/usr/bin/sen.elf"], 0o755),
        ("extra/gpioctrl.elf", aux_bins["/usr/bin/gpioctrl.elf"], 0o755),
        ("extra/up.sh", aux_bins["/usr/bin/up.sh"], 0o755),
    ]

    init_sh = """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /setting
mount -t tmpfs tmpfs /cp
mount -t tmpfs tmpfs /system
mount -t tmpfs tmpfs /usr

mkdir -p /usr/bin /usr/lib /usr/share/app /tmp/jiritsu /setting/mode /setting/sen /setting/a7c2_guard
cp /extra/bootin.elf /usr/bin/bootin.elf
cp /extra/bootin.real.elf /usr/bin/bootin.real.elf
cp /extra/sen.elf /usr/bin/sen.elf
cp /extra/gpioctrl.elf /usr/bin/gpioctrl.elf
cp /extra/up.sh /usr/bin/up.sh
cp /extra/appFw.so /usr/lib/appFw.so
cp /extra/libmpr.so /usr/lib/libmpr.so
cp /extra/image_00_32_IPSX.uxc /usr/share/app/image_00_32_IPSX.uxc
chmod 755 /usr/bin/bootin.elf /usr/bin/bootin.real.elf /usr/bin/sen.elf /usr/bin/gpioctrl.elf /usr/bin/up.sh
mount -o remount,ro /usr

cp /extra/av-cam.bin /system/av-cam.bin
cp /extra/cpapp-b.bin /cp/cpapp-b.bin
cp /extra/dmode.bin /setting/mode/dmode
touch /setting/sen/mock_sen_cfg
touch /setting/a7c2_guard/state

mknod /dev/mmca1 b 1 1
mknod /dev/mmca2 b 1 2
/sbin/mkdosfs /dev/mmca1
dd if=/extra/mmca2_sb.bin of=/dev/mmca2 bs=2048 count=1 2>/dev/null
sync

# Spawn a mock sen.elf background process so PROC_KEY_PIDS captures a live entry
/usr/bin/sen.elf &
SEN_PID=$!

cp /extra/libJit.so /tmp/jiritsu/libJit.so
cp /extra/a7c2_gate1.nonce /tmp/jiritsu/a7c2_gate1.nonce
chmod 755 /tmp/jiritsu/libJit.so

/sbin/dlopen_harness.elf
echo "HARNESS_RC=$?"

if [ -e /tmp/jiritsu/libJit.so ]; then
    echo "LIBJIT_STILL_PRESENT"
else
    echo "LIBJIT_GONE_AFTER=1"
fi
if [ -e /tmp/jiritsu/a7c2_gate1.tmp ]; then
    echo "TMP_STILL_PRESENT"
else
    echo "TMP_CLEANED_UP=1"
fi
if [ -e /etc/ld.so.preload ]; then
    echo "PRELOAD_PRESENT_ERR"
else
    echo "PRELOAD_ABSENT_AFTER=1"
fi
if touch /usr/ro_verify_after 2>/dev/null; then
    echo "ERR_USR_RW_AFTER"
else
    echo "USR_STILL_RO=1"
fi

kill $SEN_PID 2>/dev/null || true
poweroff -f
"""

    res = _boot_sony_kernel_with_libdl(init_sh, extra_files=extra_files, timeout_sec=45)
    assert not res.timed_out, f"QEMU timed out!\n{res.log[-2000:]}"
    assert res.saw_power_down, f"Missing power down!\n{res.log[-2000:]}"
    raw_report = _extract_report_bytes(res.log)
    return raw_report, nonce, targets, res.log


def test_gate1_probe_real_sony_kernel_qemu(qemu_probe_run: tuple[bytes, bytes, dict[str, bytes], str]):
    raw_report, nonce, targets, log = qemu_probe_run

    assert "DLOPEN_OK=1" in log
    assert "DLCLOSE_OK=1" in log
    assert "UNLINKED_IMMEDIATELY=1" in log
    assert "HARNESS_RC=0" in log
    assert "LIBJIT_GONE_AFTER=1" in log
    assert "TMP_CLEANED_UP=1" in log
    assert "PRELOAD_ABSENT_AFTER=1" in log
    assert "USR_STILL_RO=1" in log

    parsed = pg1.parse_gate1_report(raw_report, expected_nonce=nonce)

    hdr = parsed["header"]
    assert hdr["magic"] == "A7G1R001"
    assert hdr["version"] == 1
    assert hdr["header_size"] == 64
    assert hdr["nonce_ascii"] == nonce.decode("ascii")
    assert hdr["unlink_rc"] == 0
    assert hdr["euid"] == 0
    assert hdr["parent_pid"] > 0
    assert hdr["child_pid"] > 0
    assert hdr["child_pid"] != hdr["parent_pid"]

    for check_name, check_val in parsed["safety_checks"].items():
        assert check_val is True, f"Safety check {check_name} failed! header={hdr}"

    secs = parsed["sections"]
    assert len(secs) == 18
    assert "4.9.337-scel+" in secs["PROC_VERSION"]
    assert "Uid:\t0\t0\t0\t0" in secs["PROC_SELF_STATUS"]
    assert "dlopen_harness.elf" in secs["PROC_SELF_CMDLINE"]
    assert "libJit.so" in secs["PROC_SELF_MAPS_FILTERED"]
    assert "image_mode=" in secs["SYS_POWER_WBI"]
    assert "etc_ld_so_preload_rc=-2" in secs["PRECHECK_ERRNOS"]
    assert "tmp_jbusy_rc=-2" in secs["PRECHECK_ERRNOS"]
    assert "/usr/bin/sen.elf" in secs["PROC_KEY_PIDS"]
    assert "dmode_ascii=normal" in secs["SETTING_TREE"]
    assert "/dev/mmca1" in secs["DEV_AND_SYS_LIST"]
    assert "/dev/mmca2" in secs["DEV_AND_SYS_LIST"]

    for mount_path in ("/", "/usr", "/cp", "/system", "/setting", "/tmp", "/tmp/jiritsu"):
        assert mount_path in parsed["statfs"]
        assert parsed["statfs"][mount_path]["rc"] == 0
        assert parsed["statfs"][mount_path]["f_bsize"] > 0

    bp1 = parsed["block_probes"]["/dev/mmca1"]
    assert bp1["open_rc"] == 0
    assert bp1["read_bytes"] == 2048
    assert bp1["fs_guess"] in ("FAT", "FAT32")

    bp2 = parsed["block_probes"]["/dev/mmca2"]
    assert bp2["open_rc"] == 0
    assert bp2["read_bytes"] == 2048
    assert bp2["fs_guess"] == "EXT2"
    assert bp2["ext2_magic_hex"] == "53ef"

    for tpath, tbytes in targets.items():
        entry = parsed["file_hashes"][tpath]
        assert entry["rc"] == 0
        assert entry["size"] == len(tbytes)
        assert entry["sha256"] == hashlib.sha256(tbytes).hexdigest()

    q1_q4 = parsed["q1_q4_assessment"]
    assert set(q1_q4.keys()) == {"Q1", "Q2", "Q3", "Q4"}
    assert q1_q4["Q1"]["status"] == "PASS_EXT2_READY"
    assert q1_q4["Q4"]["status"] == "PASS"

    md = pg1.render_gate1_markdown(parsed)
    assert "# Gate 1 Read-Only Live Probe Report" in md
    assert "A7G1R001" in md
    assert hashlib.sha256(targets["/usr/lib/appFw.so"]).hexdigest() in md


def test_gate1_report_rejects_nonce_mismatch_and_crc_corruption(
    qemu_probe_run: tuple[bytes, bytes, dict[str, bytes], str],
):
    raw_report, nonce, _targets, _log = qemu_probe_run

    wrong_nonce = b"ffffffffffffffff"
    if wrong_nonce == nonce:
        wrong_nonce = b"0000000000000000"
    with pytest.raises(ValueError, match="Nonce mismatch"):
        pg1.parse_gate1_report(raw_report, expected_nonce=wrong_nonce)

    corrupt_payload = bytearray(raw_report)
    corrupt_payload[-1] ^= 0xFF
    with pytest.raises(ValueError, match="CRC-32 mismatch"):
        pg1.parse_gate1_report(bytes(corrupt_payload), expected_nonce=nonce)

    corrupt_magic = bytearray(raw_report)
    corrupt_magic[0:4] = b"XXXX"
    with pytest.raises(ValueError, match="Bad magic"):
        pg1.parse_gate1_report(bytes(corrupt_magic), expected_nonce=nonce)


def test_gate1_probe_exfat_detection_and_missing_nonce_qemu(built_gate1: dict):
    exfat_sb = bytearray(2048)
    exfat_sb[0:3] = b"\xeb\x76\x90"
    exfat_sb[3:11] = b"EXFAT   "

    probe_so_path = Path(built_gate1["gate1_probe_so"]["path"])
    if not probe_so_path.is_absolute():
        probe_so_path = PHASE1_ROOT / probe_so_path
    harness_path = Path(built_gate1["dlopen_harness_elf"]["path"])
    if not harness_path.is_absolute():
        harness_path = PHASE1_ROOT / harness_path
    probe_so_bytes = probe_so_path.read_bytes()
    harness_bytes = harness_path.read_bytes()

    init_sh = """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /setting
mount -t tmpfs tmpfs /cp
mount -t tmpfs tmpfs /system
mount -t tmpfs tmpfs /usr
mount -o remount,ro /usr

mkdir -p /tmp/jiritsu
mknod /dev/mmca1 b 1 1
dd if=/extra/exfat_sb.bin of=/dev/mmca1 bs=2048 count=1 2>/dev/null
sync

cp /extra/libJit.so /tmp/jiritsu/libJit.so
chmod 755 /tmp/jiritsu/libJit.so
/sbin/dlopen_harness.elf
echo "HARNESS2_RC=$?"
poweroff -f
"""

    res = _boot_sony_kernel_with_libdl(
        init_sh,
        extra_files=[
            ("sbin/dlopen_harness.elf", harness_bytes, 0o755),
            ("extra/libJit.so", probe_so_bytes, 0o755),
            ("extra/exfat_sb.bin", bytes(exfat_sb), 0o644),
        ],
        timeout_sec=40,
    )
    assert not res.timed_out
    assert res.saw_power_down
    assert "HARNESS2_RC=0" in res.log

    raw = _extract_report_bytes(res.log)
    parsed = pg1.parse_gate1_report(raw, expected_nonce=None)
    assert parsed["header"]["nonce_hex"] == "00" * 16
    assert parsed["safety_checks"]["nonce_verified"] is False
    assert parsed["safety_checks"]["all_hashes_ok"] is False
    assert parsed["safety_checks"]["self_unlinked"] is True
    assert parsed["block_probes"]["/dev/mmca1"]["fs_guess"] == "EXFAT"
    assert parsed["block_probes"]["/dev/mmca2"]["open_rc"] == -2

    with pytest.raises(ValueError, match="FLAG_NONCE_OK"):
        pg1.parse_gate1_report(raw, expected_nonce=b"0123456789abcdef")
