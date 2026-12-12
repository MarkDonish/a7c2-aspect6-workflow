"""Offline unit tests, ELF/Capstone audit, Tier A 73-file 154 MiB loop,
and Tier B Sony 4.9.337-scel+ QEMU real ext2/vfat lifecycle & fault-injection matrix
for Aspect6 Track B Forward Surgical Applier (ASPECT6_LIVE_DEVICE_ENABLED = False).
"""
from __future__ import annotations

import errno
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

import pytest

APPLIER_DIR = Path(__file__).resolve().parents[1]
ASPECT6_DIR = APPLIER_DIR.parent
PHASE1_ROOT = ASPECT6_DIR.parent
GUARD_DIR = PHASE1_ROOT / "guard"
M3_DIR = GUARD_DIR / "m3"
SCRIPTS_DIR = PHASE1_ROOT / "scripts"
QEMU_LOG_DIR = Path(os.environ.get("A7C2_QEMU_LOG_DIR", PHASE1_ROOT / "reports/track6_applier_qemu_20261123"))

for _p in (
    APPLIER_DIR / "tools",
    ASPECT6_DIR / "integration",
    GUARD_DIR / "tools",
    GUARD_DIR / "tests",
    M3_DIR / "tools",
    SCRIPTS_DIR,
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import applier_codec as ac  # noqa: E402
import ard_tool as at  # noqa: E402
import aspect6_host_manager as a6hm  # noqa: E402
import build_applier_worker as baw  # noqa: E402
import build_aspect6_all as b6  # noqa: E402
import build_m3_worker as bm3  # noqa: E402
import build_shim  # noqa: E402
import m3_codec as mc  # noqa: E402
import run_sony_kernel_qemu as rk  # noqa: E402
from guest_health import build_mock_im_elf
from extract_targets import Ext2Reader  # noqa: E402


def _extract_libdl() -> bytes:
    with Ext2Reader(rk.PART_DIR / "nflasha7") as a7:
        w7 = a7.walk()
        return a7.read_file_bytes(a7.read_inode(w7["/lib/libdl-2.25.so"]["ino"]))


def _compile_guest_loop_helper(tmp_path: Path) -> bytes:
    src = tmp_path / "a6_guest_loop.c"
    out = tmp_path / "a6_guest_loop"
    src.write_text(r"""
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "attach") == 0) {
        int ro = strcmp(argv[4], "ro") == 0;
        int mode = ro ? O_RDONLY : O_RDWR;
        int lfd = open(argv[2], mode);
        int bfd = open(argv[3], mode);
        if (lfd < 0 || bfd < 0) return 1;
        if (ioctl(lfd, LOOP_SET_FD, bfd) < 0) return 2;
        if (ro) {
            struct loop_info64 li;
            memset(&li, 0, sizeof(li));
            if (ioctl(lfd, LOOP_GET_STATUS64, &li) == 0) {
                li.lo_flags |= LO_FLAGS_READ_ONLY;
                (void)ioctl(lfd, LOOP_SET_STATUS64, &li);
            }
        }
        close(lfd);
        close(bfd);
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "detach") == 0) {
        int lfd = open(argv[2], O_RDONLY);
        if (lfd < 0) return 1;
        if (ioctl(lfd, LOOP_CLR_FD, 0) < 0) return 2;
        close(lfd);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "hold") == 0) {
        const char *target = argv[2];
        const char *release = argv[3];
        struct timespec ts = {0, 100000};
        int signalled = 0;
        while (access(release, F_OK) != 0) {
            int fd = open(target, O_WRONLY);
            if (fd >= 0) {
                puts("A6_WRITER_OPEN");
                fflush(stdout);
                while (access(release, F_OK) != 0) nanosleep(&ts, NULL);
                return close(fd) != 0;
            }
            if (errno != EROFS) return 3;
            if (!signalled) {
                int rfd = open("/tmp/hold_ready", O_WRONLY | O_CREAT, 0644);
                if (rfd >= 0) close(rfd);
                signalled = 1;
            }
            sched_yield();
        }
        return 0;
    }
    return 4;
}
""", encoding="utf-8")
    subprocess.run(
        [str(bm3.VENV_PY), "-m", "ziglang", "cc", "-target", "aarch64-linux-musl", "-static",
         "-Os", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(out)],
        check=True, capture_output=True, text=True,
    )
    return out.read_bytes()


def _boot_sony_with_libdl(
    init_script: str,
    extra_files: list[tuple[str, bytes, int]],
    *,
    timeout_sec: int = 90,
    log_name: str | None = None,
) -> rk.QemuBootResult:
    qemu = rk.shutil.which("qemu-system-aarch64") or str(rk.QEMU_BIN)
    vmlinux_path, rt_files = rk.ensure_sony_assets()
    libdl_bytes = _extract_libdl()

    entries = rk.build_base_entries(rt_files, init_script, shim_elf=None, extra_files=extra_files)
    S_IFREG, S_IFLNK = 0o100000, 0o120000
    entries.append(rk.CpioEntry("lib/libdl-2.25.so", S_IFREG | 0o755, libdl_bytes))
    entries.append(rk.CpioEntry("lib/libdl.so.2", S_IFLNK | 0o777, b"libdl-2.25.so"))
    cpio_bytes = rk.build_cpio_newc(entries)

    with tempfile.TemporaryDirectory(prefix="a7c2_a6_qemu_") as td:
        td_path = Path(td)
        initrd_path = td_path / "initramfs.cpio"
        initrd_path.write_bytes(cpio_bytes)
        dtb_path, bootargs = rk.build_patched_dtb(len(cpio_bytes), td_path / "virt.dtb")
        cmd = [
            qemu, "-machine", "virt,secure=off", "-cpu", "cortex-a35", "-smp", "1",
            "-m", "24576", "-nodefaults", "-display", "none", "-monitor", "none",
            "-serial", "stdio", "-nic", "none", "-no-reboot",
            "-device", f"loader,file={dtb_path},addr=0x400002000",
            "-device", f"loader,file={vmlinux_path},addr=0x400080000,force-raw=on",
            "-device", f"loader,file={initrd_path},addr=0x440000000,force-raw=on",
            "-device", "loader,addr=0x400080000,cpu-num=0",
            "-kernel", str(vmlinux_path), "-initrd", str(initrd_path), "-append", bootargs,
        ]
        res = rk.run_qemu_process(
            cmd,
            timeout_sec=float(timeout_sec),
            stop_on_restart_banner=True,
        )
        if log_name:
            QEMU_LOG_DIR.mkdir(parents=True, exist_ok=True)
            (QEMU_LOG_DIR / log_name).write_text(res.log, encoding="utf-8")
        return res


def _extract_a6_res(log: str, tag: str, nonce: bytes) -> dict:
    m = re.search(rf"A6_RES_HEX_{re.escape(tag)}=([0-9a-fA-F]{{456}})", log)
    assert m is not None, f"Missing A6_RES_HEX_{tag} in log:\n{log[-3000:]}"
    return ac.parse_a6_result(bytes.fromhex(m.group(1)), expected_nonce=nonce)


def _extract_m3_res(log: str, tag: str, nonce: bytes) -> dict:
    m = re.search(rf"M3_RES_HEX_{re.escape(tag)}=([0-9a-fA-F]{{408}})", log)
    assert m is not None, f"Missing M3_RES_HEX_{tag} in log:\n{log[-3000:]}"
    return mc.parse_m3_result(bytes.fromhex(m.group(1)), expected_nonce=nonce)


@pytest.fixture(scope="module")
def built_applier(tmp_path_factory):
    assert rk.QEMU_BIN.exists() and rk.DTC_BIN.exists()
    if not rk.SHIM_ELF.exists():
        build_shim.build()
    sha_tool = tmp_path_factory.mktemp("guest-hash") / "sha256sum"
    subprocess.run([
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-musl", "-Os",
        "-static", "-Wall", "-Wextra", "-Werror", "-I", str(GUARD_DIR / "src"),
        str(Path(__file__).with_name("guest_sha256sum.c")), "-o", str(sha_tool),
    ], check=True)
    m3_man = bm3.build()
    a6_man = baw.build()
    harness_bytes, _ = baw.compile_a6_dlopen_harness_bytes()
    m3_harness, _ = bm3.compile_m3_dlopen_harness_bytes()
    a6_so_path = Path(a6_man["aspect6_apply_worker_so"]["path"])
    m3_so_path = Path(m3_man["m3_guard_worker_so"]["path"])
    return {
        "sha256sum": sha_tool.read_bytes(),
        "a6_man": a6_man,
        "m3_man": m3_man,
        "a6_so": (a6_so_path if a6_so_path.is_absolute() else PHASE1_ROOT / a6_so_path).read_bytes(),
        "m3_so": (m3_so_path if m3_so_path.is_absolute() else PHASE1_ROOT / m3_so_path).read_bytes(),
        "a6_harness": harness_bytes,
        "m3_harness": m3_harness,
        "shim": rk.SHIM_ELF.read_bytes(),
    }


def _make_tier_b_fixtures(root: Path, *, include_reboot_flags: bool = True):
    orig = {
        "/usr/lib/appFw.so": bytes((i * 19) & 0xFF for i in range(12000)),
        "/usr/lib/libmpr.so": bytes((i * 29) & 0xFF for i in range(6000)),
        "/usr/share/app/image_00_32_IPSX.uxc": bytes((i * 41) & 0xFF for i in range(8000)),
        "/cp/cpapp-b.bin": bytes((i * 53) & 0xFF for i in range(16000)),
        "/system/av-cam.bin": bytes((i * 61) & 0xFF for i in range(14000)),
    }
    mod = {
        "/usr/lib/appFw.so": orig["/usr/lib/appFw.so"][:500] + b"A6_AP_PATCH!" + orig["/usr/lib/appFw.so"][512:] + b"\xaa" * 2048,
        "/usr/lib/libmpr.so": orig["/usr/lib/libmpr.so"][:200] + b"A6_MPR_OK" + orig["/usr/lib/libmpr.so"][209:],
        "/usr/share/app/image_00_32_IPSX.uxc": orig["/usr/share/app/image_00_32_IPSX.uxc"][:128] + b"ICON" + orig["/usr/share/app/image_00_32_IPSX.uxc"][132:] + b"\x55" * 1024,
        "/cp/cpapp-b.bin": orig["/cp/cpapp-b.bin"][:1000] + b"CP_HOOK6" + orig["/cp/cpapp-b.bin"][1008:],
        "/system/av-cam.bin": orig["/system/av-cam.bin"][:700] + b"AV_HOOK6" + orig["/system/av-cam.bin"][708:],
    }
    odir, mdir = root / "orig", root / "mod"
    odir.mkdir(parents=True, exist_ok=True)
    mdir.mkdir(parents=True, exist_ok=True)
    afd_specs, ard_specs = [], []
    for idx, tgt in enumerate(orig):
        op = odir / f"f{idx}.bin"
        mp = mdir / f"f{idx}.bin"
        op.write_bytes(orig[tgt])
        mp.write_bytes(mod[tgt])
        rflag = (at.ARD_ENTRY_REQUIRES_REBOOT if (include_reboot_flags and tgt in at.PRE_LINUX_REBOOT_TARGETS) else 0)
        afd_specs.append(ac.AfdInputSpec(tgt, op, mp, entry_flags=rflag))
        ard_specs.append(at.ArdInputSpec(tgt, op, mp, entry_flags=rflag))

    afd_path = root / "fwd.afd1"
    ard_path = root / "rb.ard1"
    ac.pack_afd(afd_specs, afd_path)
    at.pack_ard(ard_specs, ard_path)
    return orig, mod, afd_path.read_bytes(), ard_path.read_bytes()


def test_applier_offline_unit_elf_and_live_lock(built_applier, tmp_path: Path):
    so_info = built_applier["a6_man"]["aspect6_apply_worker_so"]
    assert so_info["bytes"] <= 32768
    assert so_info["dt_needed"] == []
    assert so_info["undef_syms"] == []
    assert so_info["rela_count"] == 0

    assert a6hm.ASPECT6_LIVE_DEVICE_ENABLED is False
    with pytest.raises(RuntimeError, match="ASPECT6_LIVE_DEVICE_ENABLED"):
        a6hm._refuse_if_live_disabled(True)

    # Codec roundtrip & CRC tamper detection
    orig, mod, afd_bytes, _ = _make_tier_b_fixtures(tmp_path)
    parsed_afd = ac.parse_afd(afd_bytes)
    assert len(parsed_afd["files"]) == 5
    bad_afd = bytearray(afd_bytes)
    bad_afd[-1] ^= 0xFF
    with pytest.raises(ValueError, match="CRC mismatch"):
        ac.parse_afd(bytes(bad_afd))

    nonce = b"a6_unit_nonce_01"
    armed = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP).to_bytes()
    req = ac.pack_a6_request(
        op=ac.A6_OP_APPLY_DELTA, flags=ac.A6_REQ_FLAG_WBI_DROP, nonce=nonce,
        expected_stock_bootin_sha256=b"S" * 32, expected_shim_sha256=b"H" * 32,
        armed_state_payload=armed, ard_size=123, ard_sha256=b"A" * 32,
        afd_size=len(afd_bytes), afd_sha256=hashlib.sha256(afd_bytes).hexdigest(),
    )
    assert len(req) == ac.A6_REQ_SIZE == 240
    assert ac.unpack_a6_request(req)["afd_size"] == len(afd_bytes)

    res = ac.pack_a6_result(
        op=ac.A6_OP_APPLY_DELTA, status_rc=-errno.EBUSY, step_failed=8, failed_file_index=-1,
        nonce=nonce, files_total=5, files_applied=5, files_verified=5,
        remount_ro_errno=-errno.EBUSY, wbi_drop_errno=-errno.ENOENT, wbi_mode_errno=-errno.ENOENT,
        flags=ac.A6_RES_FLAG_ALL_FILES_VERIFIED | ac.A6_RES_FLAG_REMNT_RO_EBUSY,
        wbi_mode_before="2", wbi_mode_after="-",
    )
    assert len(res) == ac.A6_RES_SIZE == 228
    p_res = ac.parse_a6_result(res, expected_nonce=nonce)
    assert (p_res["status_rc"], p_res["remount_ro_errno"], p_res["wbi_drop_errno"]) == (-errno.EBUSY, -errno.EBUSY, -errno.ENOENT)


def test_tier_a_73_real_154mib_host_and_sony_qemu(built_applier):
    info = a6hm.build_live_forward_bundle()
    assert info["total_deployment_write_bytes"] < a6hm.BUDGET_BYTES
    assert info["host_roundtrip_73_verified"] is True

    manifest = json.loads(b6.MASTER_MANIFEST.read_text(encoding="utf-8"))
    assert len(manifest["files"]) == 73
    stock_bootin = (b6.LIVE_DIR / "bootin.elf").read_bytes()
    stock_sha = hashlib.sha256(stock_bootin).hexdigest()
    shim_bytes = built_applier["shim"]
    shim_sha = hashlib.sha256(shim_bytes).hexdigest()
    afd_bytes = Path(info["afd_path"]).read_bytes()
    ard_bytes = b6.ARD_PATH.read_bytes()
    armed = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP).to_bytes()
    nonce = b"tierA_73_live_01"
    req = ac.pack_a6_request(
        op=ac.A6_OP_PRECHECK,
        flags=ac.A6_REQ_FLAG_WBI_DROP,
        nonce=nonce,
        expected_stock_bootin_sha256=stock_sha,
        expected_shim_sha256=shim_sha,
        armed_state_payload=armed,
        ard_size=len(ard_bytes),
        ard_sha256=hashlib.sha256(ard_bytes).hexdigest(),
        afd_size=len(afd_bytes),
        afd_sha256=hashlib.sha256(afd_bytes).hexdigest(),
    )

    extra = [
        ("sbin/a6_sha256sum", built_applier["sha256sum"], 0o755),
        ("sbin/a6_dlopen_harness.elf", built_applier["a6_harness"], 0o755),
        ("extra/a6_worker", built_applier["a6_so"], 0o755),
        ("extra/shim", shim_bytes, 0o755),
        ("extra/stock_bootin", stock_bootin, 0o755),
        ("extra/a6.req", req, 0o644),
        ("extra/a6.afd", afd_bytes, 0o644),
        ("extra/a6.ard", ard_bytes, 0o644),
    ]
    for f in manifest["files"]:
        tgt = f["target"]
        live_src = (b6.LIVE_DIR / "uxc" / Path(tgt).name) if f["layer"] == "resources_string" else (b6.LIVE_DIR / Path(tgt).name)
        extra.append((f"extra/live{tgt}", live_src.read_bytes(), 0o644))

    targets = " ".join(f["target"] for f in manifest["files"])
    init_sh = f"""#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o size=256m tmpfs /tmp
mount -t tmpfs -o size=64m tmpfs /setting
mount -t tmpfs -o size=32m tmpfs /cp
mount -t tmpfs -o size=32m tmpfs /system
mount -t tmpfs -o size=256m tmpfs /usr
mkdir -p /usr/bin /usr/lib /usr/share/app /tmp/jiritsu
cp /extra/shim /usr/bin/bootin.elf
cp /extra/stock_bootin /usr/bin/bootin.real.elf
chmod 0555 /usr/bin/bootin.elf /usr/bin/bootin.real.elf
for t in {targets}; do cp "/extra/live$t" "$t"; rm -f "/extra/live$t"; done
mount -o remount,ro /usr
cp /extra/a6.req /tmp/jiritsu/a7c2_a6.req
cp /extra/a6.afd /tmp/jiritsu/a7c2_a6.afd
cp /extra/a6.ard /tmp/jiritsu/a7c2_a6.ard
cp /extra/a6_worker /tmp/jiritsu/libJit.so
/sbin/a6_dlopen_harness.elf TIERA
[ ! -e /setting/a7c2_guard/state ]
[ ! -e /setting/a7c2_guard/rollback/rollback.ard1 ]
for t in {targets}; do echo "TIER_A_SHA256 $(/sbin/a6_sha256sum "$t")"; done
echo "TIER_A_DONE"
poweroff -f
"""
    res = _boot_sony_with_libdl(init_sh, extra, timeout_sec=240, log_name="tier_a_73_real_files.log")
    assert res.saw_power_down and not res.timed_out and "TIER_A_DONE" in res.log
    r = _extract_a6_res(res.log, "TIERA", nonce)
    assert (r["status_rc"], r["step_failed"], r["unlink_rc"]) == (0, 0, 0)
    assert (r["files_total"], r["files_applied"], r["files_already_applied"], r["files_verified"]) == (73, 0, 0, 0)
    assert r["flags"] & ac.A6_RES_FLAG_USR_RO_FINAL
    assert not r["flags"] & (ac.A6_RES_FLAG_STATE_ARMED | ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED |
                             ac.A6_RES_FLAG_WBI_DROPPED)

    observed = {}
    for line in res.log.splitlines():
        if line.startswith("TIER_A_SHA256 "):
            parts = line.split()
            observed[parts[2]] = parts[1]
    assert len(observed) == 73
    for f in manifest["files"]:
        assert observed[f["target"]] == f["live_sha256"], f["target"]


def test_tier_b_sony_qemu_real_ext2_vfat_lifecycle_and_faults(built_applier, tmp_path: Path):
    """Reject obsolete writes and invalid inputs without changing ext2/vfat recovery evidence."""
    originals, _, afd, ard = _make_tier_b_fixtures(tmp_path / "fixtures")
    shim = built_applier["shim"]
    stock = b"synthetic stock boot marker"
    disabled = at.GuardState(mode=at.MODE_DISABLED, flags=0).to_bytes()
    armed = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP)
    upgrade = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0, flags=at.FLAG_WBI_DROP,
                            last_event=at.EVENT_HEALTH_OK).to_bytes()
    nonce = b"readonly_tier_b1"
    req_args = dict(flags=ac.A6_REQ_FLAG_WBI_DROP, nonce=nonce,
                    expected_stock_bootin_sha256=hashlib.sha256(stock).digest(),
                    expected_shim_sha256=hashlib.sha256(shim).digest(),
                    armed_state_payload=armed.to_bytes(), ard_size=len(ard),
                    ard_sha256=hashlib.sha256(ard).digest(), afd_size=len(afd),
                    afd_sha256=hashlib.sha256(afd).digest())
    precheck = ac.pack_a6_request(op=ac.A6_OP_PRECHECK, **req_args)
    excessive = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP,
                              max_rollback_retry=3)
    queued = at.GuardState(mode=at.MODE_FLASH_DELTA, health_delay_sec=25,
                           flags=at.FLAG_WBI_DROP | at.FLAG_PENDING_FORWARD,
                           last_event=at.EVENT_ARMED_FLASH)
    cases = [
        ("RETIRED", ac.pack_a6_request(op=ac.A6_OP_APPLY_DELTA, **req_args), disabled, -errno.EPERM, 1),
        ("REQTAIL", precheck + b"x", disabled, -errno.EFBIG, 1),
        ("STATETAIL", precheck, disabled + b"x", -errno.EFBIG, 3),
        ("RETRIES", ac.pack_a6_request(op=ac.A6_OP_PRECHECK,
                                       **(req_args | {"armed_state_payload": excessive.to_bytes()})),
         disabled, -errno.EINVAL, 1),
        ("GENERATION", ac.pack_a6_request(op=ac.A6_OP_STAGE_EARLY_BOOT, **(req_args | {
            "armed_state_payload": queued.to_bytes(),
            "flags": ac.A6_REQ_FLAG_WBI_DROP | ac.A6_REQ_FLAG_ALLOW_ALREADY_APPLIED,
        })), upgrade, -errno.EBUSY, 6),
    ]
    for event in (at.EVENT_ROLLBACK_FAILED, at.EVENT_FASTBOOT_DOUBLE_CRASH,
                  at.EVENT_FASTBOOT_RETRY_EXCEEDED, at.EVENT_FASTBOOT_RESCUE_TRIGGER):
        failed = at.GuardState(mode=at.MODE_ROLLED_BACK, last_event=event).to_bytes()
        cases.append((f"FAILED{event}", precheck, failed, -errno.EBUSY, 3))
    targets = list(originals)
    extra = [(f"extra/orig_{i}", originals[target], 0o644) for i, target in enumerate(targets)]
    extra.extend([
        ("sbin/a6_guest_loop", _compile_guest_loop_helper(tmp_path), 0o755),
        ("sbin/a6_dlopen_harness.elf", built_applier["a6_harness"], 0o755),
        ("extra/usr.gz", gzip.compress((rk.PART_DIR / "nflasha7").read_bytes(), compresslevel=1), 0o644),
        ("extra/shim", shim, 0o755), ("extra/stock", stock, 0o644),
        ("extra/a6_worker", built_applier["a6_so"], 0o755),
        ("extra/afd", afd, 0o644), ("extra/ard", ard, 0o644),
    ])
    for tag, request, state, _, _ in cases:
        extra.extend([(f"extra/req_{tag}", request, 0o644), (f"extra/state_{tag}", state, 0o644)])
    disk_preamble = """#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mknod /dev/zero c 1 5
for i in 0 1 2 3; do mknod /dev/loop$i b 7 $i; done
/bin/busybox gzip -dc /extra/usr.gz > /tmp/usr.raw
dd if=/dev/zero of=/tmp/cp.raw bs=1M count=2
dd if=/dev/zero of=/tmp/system.raw bs=1M count=2
dd if=/dev/zero of=/tmp/setting.raw bs=1M count=2
/sbin/a6_guest_loop attach /dev/loop0 /tmp/usr.raw rw
/sbin/a6_guest_loop attach /dev/loop1 /tmp/cp.raw rw
/sbin/a6_guest_loop attach /dev/loop2 /tmp/system.raw rw
/sbin/a6_guest_loop attach /dev/loop3 /tmp/setting.raw rw
/sbin/mkdosfs /dev/loop1
/sbin/mkdosfs /dev/loop2
/sbin/mkdosfs /dev/loop3
mount -t ext2 -o rw,sync,noatime,nodiratime /dev/loop0 /usr
mount -t vfat -o rw,sync,noatime /dev/loop1 /cp
mount -t vfat -o rw,sync,noatime /dev/loop2 /system
mount -t vfat -o rw,sync,noatime /dev/loop3 /setting
mkdir -p /usr/bin /usr/lib /usr/share/app /tmp/jiritsu
cp /extra/shim /usr/bin/bootin.elf
cp /extra/stock /usr/bin/bootin.real.elf
cp /extra/orig_0 /usr/lib/appFw.so
cp /extra/orig_1 /usr/lib/libmpr.so
cp /extra/orig_2 /usr/share/app/image_00_32_IPSX.uxc
cp /extra/orig_3 /cp/cpapp-b.bin
cp /extra/orig_4 /system/av-cam.bin
sync
mount -t ext2 -o remount,ro,sync,noatime,nodiratime /dev/loop0 /usr
"""

    guest_checks = "\n".join(f"cmp /extra/orig_{i} {t}" for i, t in enumerate(targets))
    tags = " ".join(row[0] for row in cases)
    result = _boot_sony_with_libdl(disk_preamble + f"""
mkdir -p /setting/a7c2_guard/rollback
printf old-rollback > /extra/old_rollback
printf old-forward > /extra/old_forward
cp /extra/old_rollback /setting/a7c2_guard/rollback/rollback.ard1
cp /extra/old_forward /setting/a7c2_guard/forward.ard1
for tag in {tags}; do
    cp "/extra/req_$tag" /tmp/jiritsu/a7c2_a6.req
    cp "/extra/state_$tag" /setting/a7c2_guard/state
    cp /extra/afd /tmp/jiritsu/a7c2_a6.afd
    cp /extra/ard /tmp/jiritsu/a7c2_a6.ard
    cp /extra/a6_worker /tmp/jiritsu/libJit.so
    /sbin/a6_dlopen_harness.elf "$tag"
    cmp "/extra/state_$tag" /setting/a7c2_guard/state
    cmp /extra/old_rollback /setting/a7c2_guard/rollback/rollback.ard1
    cmp /extra/old_forward /setting/a7c2_guard/forward.ard1
    {guest_checks}
done
echo TIER_B_REFUSALS_PRESERVED_BYTES
poweroff -f
""", extra, log_name="tier_b_refusals.log")
    assert result.saw_power_down and not result.timed_out, result.log[-3000:]
    assert "TIER_B_REFUSALS_PRESERVED_BYTES" in result.log
    for tag, _, _, expected, step in cases:
        parsed = _extract_a6_res(result.log, tag, bytes(16) if tag == "REQTAIL" else nonce)
        assert (parsed["status_rc"], parsed["step_failed"], parsed["files_applied"]) == (expected, step, 0)
        assert not parsed["flags"] & (ac.A6_RES_FLAG_STATE_ARMED | ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED)


def test_early_boot_stage_preserves_all_targets_sony_qemu(built_applier, tmp_path: Path):
    original, patched, _, rollback = _make_tier_b_fixtures(tmp_path)
    targets = list(original)
    fwd_path = tmp_path / 'forward.ard1'
    specs = [at.ArdInputSpec(t, tmp_path / 'mod' / f'f{i}.bin',
                             tmp_path / 'orig' / f'f{i}.bin', at.default_entry_flags(t))
             for i, t in enumerate(targets)]
    at.pack_ard(specs, fwd_path)
    forward = fwd_path.read_bytes()
    stock = b'#!/bin/busybox sh\necho BOOTIN_REAL_OK\n'
    shim = built_applier['shim']
    nonce = b'early_stage_0001'
    armed = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0,
                          flags=at.FLAG_WBI_DROP | at.FLAG_PENDING_FORWARD,
                          health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH).to_bytes()
    req = ac.pack_a6_request(
        op=ac.A6_OP_STAGE_EARLY_BOOT,
        flags=ac.A6_REQ_FLAG_WBI_DROP | ac.A6_REQ_FLAG_ALLOW_MISSING_WBI,
        nonce=nonce, expected_stock_bootin_sha256=hashlib.sha256(stock).hexdigest(),
        expected_shim_sha256=hashlib.sha256(shim).hexdigest(), armed_state_payload=armed,
        ard_size=len(rollback), ard_sha256=hashlib.sha256(rollback).hexdigest(),
        afd_size=len(forward), afd_sha256=hashlib.sha256(forward).hexdigest())
    extra = [
        ('sbin/a6_dlopen_harness.elf', built_applier['a6_harness'], 0o755),
        ('extra/worker', built_applier['a6_so'], 0o755),
        ('extra/shim', shim, 0o755), ('extra/stock', stock, 0o755),
        ('extra/req', req, 0o644), ('extra/forward', forward, 0o644),
        ('extra/rollback', rollback, 0o644), ('extra/armed', armed, 0o644),
        ('extra/disabled', at.GuardState(mode=at.MODE_DISABLED, flags=0).to_bytes(), 0o644),
    ]
    extra += [(f'extra/original_{i}', original[t], 0o644) for i, t in enumerate(targets)]
    extra += [(f'extra/patched_{i}', patched[t], 0o644) for i, t in enumerate(targets) if not t.startswith('/usr/')]
    create = '\n'.join(f'cp /extra/original_{i} {t}' for i, t in enumerate(targets))
    compare = '\n'.join(
        f'cmp /extra/original_{i} {t}' if t.startswith('/usr/') else f'cmp /extra/patched_{i} {t}'
        for i, t in enumerate(targets)
    )
    script = f'''#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o size=16m tmpfs /setting
mount -t tmpfs -o size=16m tmpfs /cp
mount -t tmpfs -o size=16m tmpfs /system
mount -t tmpfs -o size=64m tmpfs /usr
mkdir -p /usr/bin /usr/lib /usr/share/app /setting/a7c2_guard /tmp/jiritsu
cp /extra/shim /usr/bin/bootin.elf
cp /extra/stock /usr/bin/bootin.real.elf
{create}
cp /extra/disabled /setting/a7c2_guard/state
mount -o remount,ro /usr
cp /extra/forward /tmp/jiritsu/a7c2_a6.fard
cp /extra/rollback /tmp/jiritsu/a7c2_a6.ard
cp /extra/req /tmp/jiritsu/a7c2_a6.req
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/a6_dlopen_harness.elf EARLY
{compare}
cmp /extra/armed /setting/a7c2_guard/state
cmp /extra/forward /setting/a7c2_guard/forward.ard1
cmp /extra/rollback /setting/a7c2_guard/rollback/rollback.ard1
[ ! -e /tmp/jiritsu/a7c2_a6.fard ] && [ ! -e /tmp/jiritsu/a7c2_a6.ard ]
grep ' /usr ' /proc/mounts
echo EARLY_STAGE_HYBRID_OK
poweroff -f
'''
    res = _boot_sony_with_libdl(script, extra, timeout_sec=90)
    assert res.saw_power_down and not res.timed_out
    assert 'EARLY_STAGE_HYBRID_OK' in res.log
    assert re.search(r' /usr \S+ ro[, ]', res.log)
    result = _extract_a6_res(res.log, 'EARLY', nonce)
    assert (result['status_rc'], result['step_failed'], result['files_total'],
            result['files_applied'], result['files_verified']) == (0, 0, len(targets), 2, len(targets))
    required = (ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED | ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED |
                ac.A6_RES_FLAG_STATE_ARMED | ac.A6_RES_FLAG_USR_RO_FINAL | ac.A6_RES_FLAG_ALL_FILES_VERIFIED)
    assert result['flags'] & required == required


def _compile_reboot_snapshot_helper(tmp_path: Path) -> bytes:
    """Trace the real shim syscall and serialize actual target differences before reboot."""
    source = tmp_path / 'trace_reboot.c'
    output = tmp_path / 'trace_reboot'
    source.write_text(r'''
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

struct registers { uint64_t x[31], sp, pc, pstate; };

static int snapshot(void) {
    char path[256], baseline[280];
    unsigned char before[4096], after[4096];
    FILE *list = fopen("/extra/targets", "r");
    if (!list) return 1;
    unsigned idx = 0;
    while (fgets(path, sizeof(path), list)) {
        path[strcspn(path, "\r\n")] = 0;
        if (snprintf(baseline, sizeof(baseline), "/extra/live%s", path) >= (int)sizeof(baseline)) return 2;
        FILE *original = fopen(baseline, "rb"), *actual = fopen(path, "rb");
        struct stat st;
        if (!original || !actual || fstat(fileno(actual), &st)) return 3;
        printf("A6_SNAPSHOT_SIZE %u %lld\n", idx, (long long)st.st_size);
        unsigned long long offset = 0;
        for (;;) {
            size_t n = fread(after, 1, sizeof(after), actual);
            size_t m = fread(before, 1, n, original);
            if (!n) break;
            if (n != m || memcmp(before, after, n)) {
                printf("A6_SNAPSHOT_BLOCK %u %llu ", idx, offset);
                for (size_t i = 0; i < n; i++) printf("%02x", after[i]);
                putchar('\n');
            }
            offset += n;
        }
        if (ferror(original) || ferror(actual)) return 4;
        fclose(original); fclose(actual); idx++;
    }
    fclose(list);
    FILE *state = fopen("/setting/a7c2_guard/state", "rb");
    if (!state) return 5;
    printf("A6_SNAPSHOT_STATE ");
    for (unsigned i = 0; i < 64; i++) {
        int value = fgetc(state);
        if (value == EOF) return 6;
        printf("%02x", (unsigned)value);
    }
    fclose(state);
    printf("\nA6_SNAPSHOT_FORWARD_ABSENT %d\n", access("/setting/a7c2_guard/forward.ard1", F_OK) != 0 && errno == ENOENT);
    printf("A6_SNAPSHOT_COMPLETE %u\n", idx);
    fflush(stdout);
    return 0;
}

int main(void) {
    pid_t child = fork();
    if (child < 0) return 10;
    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) _exit(11);
        raise(SIGSTOP);
        execl("/usr/bin/bootin.elf", "bootin.elf", (char *)0);
        _exit(12);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFSTOPPED(status)) return 13;
    if (ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_TRACESYSGOOD) < 0) return 14;
    for (;;) {
        if (ptrace(PTRACE_SYSCALL, child, 0, 0) < 0) return 15;
        if (waitpid(child, &status, 0) != child) return 16;
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (!WIFSTOPPED(status)) return 17;
        if (WSTOPSIG(status) == (SIGTRAP | 0x80)) {
            struct registers regs;
            struct iovec iov = { &regs, sizeof(regs) };
            if (ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iov) < 0) return 18;
            if (regs.x[8] == 142) {
                puts("A6_REBOOT_SYSCALL_ENTERED");
                if (snapshot()) return 19;
            }
        }
    }
}
''', encoding='utf-8')
    subprocess.run([str(bm3.VENV_PY), '-m', 'ziglang', 'cc', '-target', 'aarch64-linux-musl',
                    '-static', '-Os', '-Wall', '-Wextra', '-Werror', str(source), '-o', str(output)],
                   check=True, capture_output=True, text=True)
    return output.read_bytes()


def test_sony_qemu_records_real_reboot_syscall_and_actual_target_delta(built_applier, tmp_path: Path):
    target = '/cp/cpapp-b.bin'
    original = b'BEFORE' * 300
    patched = original[:81] + b'AFTER!' + original[87:] + b'new'
    (tmp_path / 'original').write_bytes(original)
    (tmp_path / 'patched').write_bytes(patched)
    forward_path = tmp_path / 'forward'
    at.pack_ard([at.ArdInputSpec(target, tmp_path / 'patched', tmp_path / 'original',
                                 at.ARD_ENTRY_REQUIRES_REBOOT)], forward_path)
    state = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0,
                          flags=at.FLAG_WBI_DROP | at.FLAG_PENDING_FORWARD,
                          last_event=at.EVENT_ARMED_FLASH).to_bytes()
    extra = [
        ('sbin/trace_reboot', _compile_reboot_snapshot_helper(tmp_path), 0o755),
        ('extra/shim', built_applier['shim'], 0o755),
        ('extra/forward', forward_path.read_bytes(), 0o644),
        ('extra/state', state, 0o644), ('extra/targets', (target + '\n').encode(), 0o644),
        ('extra/live' + target, original, 0o644),
    ]
    script = '''#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /setting
mount -t tmpfs tmpfs /cp
mount -t tmpfs tmpfs /usr
mkdir -p /usr/bin /setting/a7c2_guard/rollback
cp /extra/shim /usr/bin/bootin.elf
cp /extra/state /setting/a7c2_guard/state
cp /extra/forward /setting/a7c2_guard/forward.ard1
cp /extra/live/cp/cpapp-b.bin /cp/cpapp-b.bin
mount -o remount,ro /usr
/sbin/trace_reboot
poweroff -f
'''
    res = _boot_sony_with_libdl(script, extra, timeout_sec=90)
    assert res.saw_restarting_system and not res.timed_out, res.log[-3000:]
    assert 'A6_REBOOT_SYSCALL_ENTERED' in res.log
    assert 'A6_SNAPSHOT_FORWARD_ABSENT 1' in res.log
    assert 'A6_SNAPSHOT_COMPLETE 1' in res.log
    size = re.search(r'A6_SNAPSHOT_SIZE 0 (\d+)', res.log)
    block = re.search(r'A6_SNAPSHOT_BLOCK 0 0 ([0-9a-f]+)', res.log)
    assert size and int(size.group(1)) == len(patched)
    assert block and bytes.fromhex(block.group(1)) == patched


@pytest.mark.parametrize('corrupt_after_stage', [False, True], ids=['success', 'postwrite_hash_fault'])
def test_early_boot_73_file_two_boot_recovery_sony_qemu(built_applier, tmp_path: Path, corrupt_after_stage: bool):
    """Verify hybrid stage-apply (Pre-Linux direct write + /usr early-boot single-boot convergence) and rollback."""
    manifest = json.loads(b6.MASTER_MANIFEST.read_text(encoding='utf-8'))
    plan = b6.file_plan()
    assert len(plan) == len(manifest['files']) == 73
    forward = a6hm.FORWARD_ARD_PATH.read_bytes()
    rollback = b6.ARD_PATH.read_bytes()
    stock = b'#!/bin/busybox sh\n/usr/bin/im.elf &\necho EARLY_REAL_BOOTIN\n'
    shim = built_applier['shim']
    nonce = b'early73_stage_01'
    queued = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0,
                           flags=at.FLAG_WBI_DROP | at.FLAG_PENDING_FORWARD,
                           health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH).to_bytes()
    healthy = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0, flags=at.FLAG_WBI_DROP,
                            health_delay_sec=25, last_event=at.EVENT_HEALTH_OK, boot_count=1).to_bytes()
    req = ac.pack_a6_request(
        op=ac.A6_OP_STAGE_EARLY_BOOT,
        flags=ac.A6_REQ_FLAG_WBI_DROP | ac.A6_REQ_FLAG_ALLOW_MISSING_WBI,
        nonce=nonce, expected_stock_bootin_sha256=hashlib.sha256(stock).hexdigest(),
        expected_shim_sha256=hashlib.sha256(shim).hexdigest(), armed_state_payload=queued,
        ard_size=len(rollback), ard_sha256=hashlib.sha256(rollback).hexdigest(),
        afd_size=len(forward), afd_sha256=hashlib.sha256(forward).hexdigest())
    damaged = bytearray(forward)
    damaged[32 + 16] ^= 1
    struct.pack_into('<I', damaged, 28, zlib.crc32(damaged[32:]) & 0xFFFFFFFF)
    targets = [p['target'] for p in plan]
    entries = [
        ("sbin/a6_sha256sum", built_applier["sha256sum"], 0o755),
        ('sbin/a6_dlopen_harness.elf', built_applier['a6_harness'], 0o755),
        ('sbin/trace_reboot', _compile_reboot_snapshot_helper(tmp_path), 0o755),
        ('extra/health_im', build_mock_im_elf(tmp_path), 0o755),
        ('extra/worker', built_applier['a6_so'], 0o755),
        ('extra/shim', shim, 0o755), ('extra/stock', stock, 0o755),
        ('extra/request', req, 0o644), ('extra/forward', forward, 0o644),
        ('extra/corrupt', bytes(damaged), 0o644), ('extra/rollback', rollback, 0o644),
        ('extra/queued', queued, 0o644), ('extra/healthy', healthy, 0o644),
        ('extra/disabled', at.GuardState(mode=at.MODE_DISABLED, flags=0).to_bytes(), 0o644),
        ('extra/targets', ('\n'.join(targets) + '\n').encode(), 0o644),
    ]
    entries.extend(('extra/live' + p['target'], Path(p['live']).read_bytes(), 0o644) for p in plan)
    entries.extend(('extra/patched' + p['target'], Path(p['patched']).read_bytes(), 0o644)
                   for p in plan if not p['target'].startswith('/usr/'))
    target_list = ' '.join(targets)
    pre_verify = '\n'.join(
        f'cmp "/extra/live{t}" "{t}"' if t.startswith('/usr/') else f'cmp "/extra/patched{t}" "{t}"'
        for t in targets
    )
    if corrupt_after_stage:
        tail_cmd = '''
cp /extra/corrupt /setting/a7c2_guard/forward.ard1
/sbin/trace_reboot
poweroff -f
'''
    else:
        tail_cmd = f'''
/sbin/trace_reboot
[ ! -e /setting/a7c2_guard/forward.ard1 ]
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
for t in {target_list}; do echo "EARLY73_SHA256 $(/sbin/a6_sha256sum "$t")"; done
attempt=0
while [ "$attempt" -lt 35 ]; do
    if cmp -s /extra/healthy /setting/a7c2_guard/state; then echo EARLY73_HEALTH_OK; break; fi
    attempt=$((attempt + 1))
    sleep 1
done
poweroff -f
'''
    init = f'''#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o size=256m tmpfs /usr
mount -t tmpfs -o size=32m tmpfs /cp
mount -t tmpfs -o size=32m tmpfs /system
mount -t tmpfs -o size=16m tmpfs /setting
mkdir -p /usr/bin /usr/lib /usr/share/app /setting/a7c2_guard /tmp/jiritsu
cp /extra/health_im /usr/bin/im.elf
cp /extra/shim /usr/bin/bootin.elf
cp /extra/stock /usr/bin/bootin.real.elf
for t in {target_list}; do cp "/extra/live$t" "$t"; done
cp /extra/disabled /setting/a7c2_guard/state
mount -o remount,ro /usr
cp /extra/request /tmp/jiritsu/a7c2_a6.req
cp /extra/forward /tmp/jiritsu/a7c2_a6.fard
cp /extra/rollback /tmp/jiritsu/a7c2_a6.ard
(while [ ! -f /tmp/jiritsu/a7c2_a6.res ]; do
   grep ' /usr ' /proc/mounts | grep -q ' ro[, ]' || echo RW >> /tmp/usr_writable
   sleep 0.05
 done) &
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/a6_dlopen_harness.elf EARLY73
wait
[ ! -s /tmp/usr_writable ]
{pre_verify}
cmp /extra/queued /setting/a7c2_guard/state
cmp /extra/forward /setting/a7c2_guard/forward.ard1
cmp /extra/rollback /setting/a7c2_guard/rollback/rollback.ard1
[ ! -e /tmp/jiritsu/a7c2_a6.fard ] && [ ! -e /tmp/jiritsu/a7c2_a6.ard ]
echo EARLY73_STAGE_HYBRID_OK
{tail_cmd}'''
    suffix = 'fault' if corrupt_after_stage else 'success'
    first = _boot_sony_with_libdl(init, entries, timeout_sec=300,
                                   log_name=f'early_boot_73_{suffix}_boot1.log')
    assert not first.timed_out, first.log[-4000:]
    assert 'EARLY73_STAGE_HYBRID_OK' in first.log
    result = _extract_a6_res(first.log, 'EARLY73', nonce)
    assert (result['status_rc'], result['step_failed'], result['files_total'],
            result['files_applied'], result['files_verified']) == (0, 0, 73, 2, 73)
    required = (ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED | ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED |
                ac.A6_RES_FLAG_STATE_ARMED | ac.A6_RES_FLAG_USR_RO_INITIAL | ac.A6_RES_FLAG_USR_RO_FINAL)
    assert result['flags'] & required == required
    if result['wbi_drop_errno'] == 0:
        assert result['wbi_mode_after'] == '0' and result['flags'] & ac.A6_RES_FLAG_WBI_DROPPED
    else:
        assert result['wbi_drop_errno'] == result['wbi_mode_errno'] == -errno.ENOENT

    if not corrupt_after_stage:
        assert first.saw_power_down and not first.saw_restarting_system
        assert 'A6_REBOOT_SYSCALL_ENTERED' not in first.log
        assert 'EARLY_REAL_BOOTIN' in first.log and 'EARLY73_HEALTH_OK' in first.log
        observed = {}
        for line in first.log.splitlines():
            if line.startswith('EARLY73_SHA256 '):
                parts = line.split()
                observed[parts[2]] = parts[1]
        assert len(observed) == 73
        for rec in manifest['files']:
            assert observed[rec['target']] == rec['patched_sha256'], rec['target']
        return

    assert first.saw_restarting_system
    assert 'A6_REBOOT_SYSCALL_ENTERED' in first.log and 'A6_SNAPSHOT_FORWARD_ABSENT 1' in first.log
    assert 'A6_SNAPSHOT_COMPLETE 73' in first.log
    state_match = re.search(r'A6_SNAPSHOT_STATE ([0-9a-f]{128})', first.log)
    assert state_match
    state = at.GuardState.from_bytes(bytes.fromhex(state_match.group(1)))
    assert state.mode == at.MODE_ROLLED_BACK and state.boot_pending == 0 and state.boot_count == 1
    assert state.last_event == at.EVENT_ROLLED_BACK and state.last_errno == -errno.EIO

    snapshot = tmp_path / 'reconstructed'
    sizes = {int(i): int(n) for i, n in re.findall(r'A6_SNAPSHOT_SIZE (\d+) (\d+)', first.log)}
    assert set(sizes) == set(range(73))
    for idx, p in enumerate(plan):
        out = snapshot / p['target'].lstrip('/')
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p['live'], out)
        with out.open('r+b') as f:
            f.truncate(sizes[idx])
    for i, offset, hex_data in re.findall(r'A6_SNAPSHOT_BLOCK (\d+) (\d+) ([0-9a-f]+)', first.log):
        idx = int(i)
        data = bytes.fromhex(hex_data)
        with (snapshot / plan[idx]['target'].lstrip('/')).open('r+b') as f:
            f.seek(int(offset))
            f.write(data)
    for p, rec in zip(plan, manifest['files']):
        assert b6.sha256_path(snapshot / p['target'].lstrip('/')) == rec['live_sha256'], p['target']


def test_v4_to_v5_active_upgrade_and_rollback_sony_qemu(built_applier, tmp_path: Path):
    """Verify live committed v4 -> v5 active upgrade via ALLOW_ALREADY_APPLIED and rollback to Gate 1."""
    v4_fard = APPLIER_DIR / 'tests/fixtures/forward_v4_live_20261125.ard1'
    assert hashlib.sha256(v4_fard.read_bytes()).hexdigest() == '2840bd9e1f893e7c616d27fdced34081e5f5991b45c99c4ab12adf680a0e5ddd'
    manifest = json.loads(b6.MASTER_MANIFEST.read_text(encoding='utf-8'))
    plan = b6.file_plan()
    v4_tree = tmp_path / 'v4_tree'
    for p in plan:
        dst = v4_tree / p['target'].lstrip('/')
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p['live'], dst)
    at.apply_ard_host(v4_fard, v4_tree)

    forward = a6hm.FORWARD_ARD_PATH.read_bytes()
    rollback = b6.ARD_PATH.read_bytes()
    stock = b'#!/bin/busybox sh\necho UPGRADE_REAL_BOOTIN\n'
    shim = built_applier['shim']
    nonce = b'v4_to_v5_upgr_01'
    v4_committed = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0, flags=at.FLAG_WBI_DROP,
                                 health_delay_sec=25, last_event=at.EVENT_HEALTH_OK, boot_count=1).to_bytes()
    queued = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0,
                           flags=at.FLAG_WBI_DROP | at.FLAG_PENDING_FORWARD,
                           health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH).to_bytes()
    req = ac.pack_a6_request(
        op=ac.A6_OP_STAGE_EARLY_BOOT,
        flags=ac.A6_REQ_FLAG_WBI_DROP | ac.A6_REQ_FLAG_ALLOW_ALREADY_APPLIED,
        nonce=nonce, expected_stock_bootin_sha256=hashlib.sha256(stock).hexdigest(),
        expected_shim_sha256=hashlib.sha256(shim).hexdigest(), armed_state_payload=queued,
        ard_size=len(rollback), ard_sha256=hashlib.sha256(rollback).hexdigest(),
        afd_size=len(forward), afd_sha256=hashlib.sha256(forward).hexdigest())

    targets = [p['target'] for p in plan]
    target_list = ' '.join(targets)
    entries = [
        ("sbin/a6_sha256sum", built_applier["sha256sum"], 0o755),
        ('sbin/a6_dlopen_harness.elf', built_applier['a6_harness'], 0o755),
        ('extra/worker', built_applier['a6_so'], 0o755),
        ('extra/shim', shim, 0o755), ('extra/stock', stock, 0o755),
        ('extra/request', req, 0o644), ('extra/forward', forward, 0o644),
        ('extra/rollback', rollback, 0o644), ('extra/v4_state', v4_committed, 0o644),
    ]
    entries.extend(('extra/v4' + p['target'], (v4_tree / p['target'].lstrip('/')).read_bytes(), 0o644) for p in plan)
    entries.extend(('extra/patched' + p['target'], Path(p['patched']).read_bytes(), 0o644)
                   for p in plan if not p['target'].startswith('/usr/'))
    pre_verify = '\n'.join(
        f'cmp "/extra/v4{t}" "{t}"' if t.startswith('/usr/') else f'cmp "/extra/patched{t}" "{t}"'
        for t in targets
    )
    init = f'''#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o size=256m tmpfs /usr
mount -t tmpfs -o size=32m tmpfs /cp
mount -t tmpfs -o size=32m tmpfs /system
mount -t tmpfs -o size=16m tmpfs /setting
mkdir -p /sys/power /usr/bin /usr/lib /usr/share/app /setting/a7c2_guard /tmp/jiritsu
mount -t tmpfs tmpfs /sys/power
printf '0' > /sys/power/image_drop
printf '2\\n' > /sys/power/image_mode
cp /extra/shim /usr/bin/bootin.elf
cp /extra/stock /usr/bin/bootin.real.elf
for t in {target_list}; do cp "/extra/v4$t" "$t"; done
cp /extra/v4_state /setting/a7c2_guard/state
mount -o remount,ro /usr
cp /extra/request /tmp/jiritsu/a7c2_a6.req
cp /extra/forward /tmp/jiritsu/a7c2_a6.fard
cp /extra/rollback /tmp/jiritsu/a7c2_a6.ard
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/a6_dlopen_harness.elf V4TOV5
{pre_verify}
(/usr/bin/bootin.elf)
[ ! -e /setting/a7c2_guard/forward.ard1 ]
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
for t in {target_list}; do echo "V5_SHA256 $(/sbin/a6_sha256sum "$t")"; done
echo V4_TO_V5_DONE
poweroff -f
'''
    res = _boot_sony_with_libdl(init, entries, timeout_sec=300, log_name='v4_to_v5_upgrade.log')
    assert res.saw_power_down and not res.saw_restarting_system and not res.timed_out, res.log[-4000:]
    assert 'V4_TO_V5_DONE' in res.log and 'UPGRADE_REAL_BOOTIN' in res.log
    r = _extract_a6_res(res.log, 'V4TOV5', nonce)
    assert (r['status_rc'], r['step_failed'], r['files_total']) == (0, 0, 73)
    assert (r['files_applied'], r['files_already_applied'], r['files_verified']) == (2, 0, 73)
    assert (r['wbi_mode_before'], r['wbi_mode_after']) == ('2', '0')
    assert (r['flags'] & ac.A6_RES_FLAG_WBI_DROPPED) != 0
    observed = {}
    for line in res.log.splitlines():
        if line.startswith('V5_SHA256 '):
            parts = line.split()
            observed[parts[2]] = parts[1]
    assert len(observed) == 73
    for rec in manifest['files']:
        assert observed[rec['target']] == rec['patched_sha256'], rec['target']


def test_v5_committed_stage_rollback_single_cold_boot_sony_qemu(built_applier, tmp_path: Path):
    """Verify active v5 (with 0x200..0x36c dirty) -> --op stage-rollback -> 1 cold boot restores 73/73 Gate 1 files."""
    v5_fard = APPLIER_DIR / 'tests/fixtures/forward_v5_live_20261125.ard1'
    assert hashlib.sha256(v5_fard.read_bytes()).hexdigest() == 'f2cb1bcd4a7cd91788c49a1a7d9e7827faa52b21e3d72e28bc6d6eafd0e054d6'
    manifest = json.loads(b6.MASTER_MANIFEST.read_text(encoding='utf-8'))
    plan = b6.file_plan()
    v5_tree = tmp_path / 'v5_tree'
    for p in plan:
        dst = v5_tree / p['target'].lstrip('/')
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p['live'], dst)
    at.apply_ard_host(v5_fard, v5_tree)

    rollback = b6.ARD_PATH.read_bytes()
    stock = b'#!/bin/busybox sh\necho RB_REAL_BOOTIN\n'
    shim = built_applier['shim']
    nonce = b'v5_stage_rb_0001'
    v5_committed = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=0, flags=at.FLAG_WBI_DROP,
        health_delay_sec=25, last_event=at.EVENT_HEALTH_OK, boot_count=1,
    ).to_bytes()
    rb_armed = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP,
        health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH,
    ).to_bytes()
    expected_final = at.GuardState(
        mode=at.MODE_ROLLED_BACK, boot_pending=0, rollback_attempts=0, max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP, health_delay_sec=25, last_event=at.EVENT_ROLLED_BACK,
        last_errno=0, boot_count=1,
    ).to_bytes()
    req = ac.pack_a6_request(
        op=ac.A6_OP_STAGE_ROLLBACK, flags=ac.A6_REQ_FLAG_WBI_DROP, nonce=nonce,
        expected_stock_bootin_sha256=hashlib.sha256(stock).hexdigest(),
        expected_shim_sha256=hashlib.sha256(shim).hexdigest(),
        armed_state_payload=rb_armed, ard_size=len(rollback),
        ard_sha256=hashlib.sha256(rollback).hexdigest(),
        afd_size=0, afd_sha256=b'\x00' * 32,
    )

    targets = [p['target'] for p in plan]
    target_list = ' '.join(targets)
    entries = [
        ("sbin/a6_sha256sum", built_applier["sha256sum"], 0o755),
        ('sbin/a6_dlopen_harness.elf', built_applier['a6_harness'], 0o755),
        ('extra/worker', built_applier['a6_so'], 0o755),
        ('extra/shim', shim, 0o755), ('extra/stock', stock, 0o755),
        ('extra/request', req, 0o644), ('extra/rollback', rollback, 0o644),
        ('extra/v5_state', v5_committed, 0o644), ('extra/rb_armed', rb_armed, 0o644),
        ('extra/expected_final', expected_final, 0o644),
    ]
    entries.extend(('extra/v5' + p['target'], (v5_tree / p['target'].lstrip('/')).read_bytes(), 0o644) for p in plan)
    entries.extend(('extra/live' + p['target'], Path(p['live']).read_bytes(), 0o644)
                   for p in plan if not p['target'].startswith('/usr/'))
    pre_rb_verify = '\n'.join(
        f'cmp "/extra/v5{t}" "{t}"' if t.startswith('/usr/') else f'cmp "/extra/live{t}" "{t}"'
        for t in targets
    )
    init = f'''#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o size=256m tmpfs /usr
mount -t tmpfs -o size=32m tmpfs /cp
mount -t tmpfs -o size=32m tmpfs /system
mount -t tmpfs -o size=16m tmpfs /setting
mkdir -p /sys/power /usr/bin /usr/lib /usr/share/app /setting/a7c2_guard /tmp/jiritsu
mount -t tmpfs tmpfs /sys/power
printf '0' > /sys/power/image_drop
printf '2\\n' > /sys/power/image_mode
cp /extra/shim /usr/bin/bootin.elf
cp /extra/stock /usr/bin/bootin.real.elf
for t in {target_list}; do cp "/extra/v5$t" "$t"; done
cp /extra/v5_state /setting/a7c2_guard/state
printf 'stale_forward' > /setting/a7c2_guard/forward.ard1
mount -o remount,ro /usr
cp /extra/request /tmp/jiritsu/a7c2_a6.req
cp /extra/rollback /tmp/jiritsu/a7c2_a6.ard
(while [ ! -f /tmp/jiritsu/a7c2_a6.res ]; do
   grep ' /usr ' /proc/mounts | grep -q ' ro[, ]' || echo RW >> /tmp/usr_writable
   sleep 0.05
 done) &
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/a6_dlopen_harness.elf V5_RB
wait
[ ! -s /tmp/usr_writable ]
[ ! -e /setting/a7c2_guard/forward.ard1 ]
{pre_rb_verify}
rm -rf /extra/v5
cmp /extra/rb_armed /setting/a7c2_guard/state
cmp /extra/rollback /setting/a7c2_guard/rollback/rollback.ard1
(/usr/bin/bootin.elf)
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
cmp /extra/expected_final /setting/a7c2_guard/state
for t in {target_list}; do echo "RB73_SHA256 $(/sbin/a6_sha256sum "$t")"; done
echo V5_STAGE_ROLLBACK_DONE
poweroff -f
'''
    res = _boot_sony_with_libdl(init, entries, timeout_sec=300, log_name='v5_stage_rollback_single_boot.log')
    assert res.saw_power_down and not res.saw_restarting_system and not res.timed_out, res.log[-4000:]
    assert 'V5_STAGE_ROLLBACK_DONE' in res.log and 'RB_REAL_BOOTIN' in res.log
    r = _extract_a6_res(res.log, 'V5_RB', nonce)
    assert (r['status_rc'], r['step_failed'], r['files_total']) == (0, 0, 73)
    assert (r['files_applied'], r['files_already_applied'], r['files_verified']) == (2, 0, 73)
    assert (r['wbi_mode_before'], r['wbi_mode_after']) == ('2', '0')
    assert (r['flags'] & ac.A6_RES_FLAG_WBI_DROPPED) != 0
    assert (r['flags'] & ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED) == 0
    observed = {}
    for line in res.log.splitlines():
        if line.startswith('RB73_SHA256 '):
            parts = line.split()
            observed[parts[2]] = parts[1]
    assert len(observed) == 73
    for rec in manifest['files']:
        assert observed[rec['target']] == rec['live_sha256'], rec['target']


def test_v5_to_v6_active_upgrade_and_stage_rollback_sony_qemu(built_applier, tmp_path: Path):
    """Verify live committed v5 -> v6 active upgrade (0x200..0x36c zero-wiped) -> stage-rollback to Gate 1."""
    v5_fard = APPLIER_DIR / 'tests/fixtures/forward_v5_live_20261125.ard1'
    manifest = json.loads(b6.MASTER_MANIFEST.read_text(encoding='utf-8'))
    plan = b6.file_plan()
    v5_tree = tmp_path / 'v5_tree'
    for p in plan:
        dst = v5_tree / p['target'].lstrip('/')
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p['live'], dst)
    at.apply_ard_host(v5_fard, v5_tree)

    forward = a6hm.FORWARD_ARD_PATH.read_bytes()
    rollback = b6.ARD_PATH.read_bytes()
    stock = b'#!/bin/busybox sh\necho V6_REAL_BOOTIN\n'
    shim = built_applier['shim']
    up_nonce = b'v5_to_v6_upgr_01'
    rb_nonce = b'v6_to_g1_rb_0001'
    v5_committed = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=0, flags=at.FLAG_WBI_DROP,
        health_delay_sec=25, last_event=at.EVENT_HEALTH_OK, boot_count=1,
    ).to_bytes()
    queued = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=0,
        flags=at.FLAG_WBI_DROP | at.FLAG_PENDING_FORWARD,
        health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH,
    ).to_bytes()
    v6_healthy = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=0, flags=at.FLAG_WBI_DROP,
        health_delay_sec=25, last_event=at.EVENT_HEALTH_OK, boot_count=2,
    ).to_bytes()
    rb_armed = at.GuardState(
        mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP,
        health_delay_sec=25, last_event=at.EVENT_ARMED_FLASH,
    ).to_bytes()
    req_up = ac.pack_a6_request(
        op=ac.A6_OP_STAGE_EARLY_BOOT,
        flags=ac.A6_REQ_FLAG_WBI_DROP | ac.A6_REQ_FLAG_ALLOW_ALREADY_APPLIED,
        nonce=up_nonce, expected_stock_bootin_sha256=hashlib.sha256(stock).hexdigest(),
        expected_shim_sha256=hashlib.sha256(shim).hexdigest(), armed_state_payload=queued,
        ard_size=len(rollback), ard_sha256=hashlib.sha256(rollback).hexdigest(),
        afd_size=len(forward), afd_sha256=hashlib.sha256(forward).hexdigest(),
    )
    req_rb = ac.pack_a6_request(
        op=ac.A6_OP_STAGE_ROLLBACK, flags=ac.A6_REQ_FLAG_WBI_DROP,
        nonce=rb_nonce, expected_stock_bootin_sha256=hashlib.sha256(stock).hexdigest(),
        expected_shim_sha256=hashlib.sha256(shim).hexdigest(), armed_state_payload=rb_armed,
        ard_size=len(rollback), ard_sha256=hashlib.sha256(rollback).hexdigest(),
        afd_size=0, afd_sha256=b'\x00' * 32,
    )

    targets = [p['target'] for p in plan]
    target_list = ' '.join(targets)
    entries = [
        ("sbin/a6_sha256sum", built_applier["sha256sum"], 0o755),
        ('sbin/a6_dlopen_harness.elf', built_applier['a6_harness'], 0o755),
        ('extra/worker', built_applier['a6_so'], 0o755),
        ('extra/shim', shim, 0o755), ('extra/stock', stock, 0o755),
        ('extra/req_up', req_up, 0o644), ('extra/req_rb', req_rb, 0o644),
        ('extra/forward', forward, 0o644), ('extra/rollback', rollback, 0o644),
        ('extra/v5_state', v5_committed, 0o644), ('extra/v6_healthy', v6_healthy, 0o644),
    ]
    entries.extend(('extra/v5' + p['target'], (v5_tree / p['target'].lstrip('/')).read_bytes(), 0o644) for p in plan)
    entries.extend(('extra/patched' + p['target'], Path(p['patched']).read_bytes(), 0o644)
                   for p in plan if not p['target'].startswith('/usr/'))
    pre_up_verify = '\n'.join(
        f'cmp "/extra/v5{t}" "{t}"' if t.startswith('/usr/') else f'cmp "/extra/patched{t}" "{t}"'
        for t in targets
    )
    init = f'''#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o size=256m tmpfs /usr
mount -t tmpfs -o size=32m tmpfs /cp
mount -t tmpfs -o size=32m tmpfs /system
mount -t tmpfs -o size=16m tmpfs /setting
mkdir -p /sys/power /usr/bin /usr/lib /usr/share/app /setting/a7c2_guard /tmp/jiritsu
mount -t tmpfs tmpfs /sys/power
printf '0' > /sys/power/image_drop
printf '2\\n' > /sys/power/image_mode
cp /extra/shim /usr/bin/bootin.elf
cp /extra/stock /usr/bin/bootin.real.elf
for t in {target_list}; do cp "/extra/v5$t" "$t"; done
cp /extra/v5_state /setting/a7c2_guard/state
mount -o remount,ro /usr

cp /extra/req_up /tmp/jiritsu/a7c2_a6.req
cp /extra/forward /tmp/jiritsu/a7c2_a6.fard
cp /extra/rollback /tmp/jiritsu/a7c2_a6.ard
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/a6_dlopen_harness.elf V5TOV6
{pre_up_verify}
rm -rf /extra/v5
(/usr/bin/bootin.elf)
[ ! -e /setting/a7c2_guard/forward.ard1 ]
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
for t in {target_list}; do echo "V6_SHA256 $(/sbin/a6_sha256sum "$t")"; done

cp /extra/v6_healthy /setting/a7c2_guard/state
printf '2\\n' > /sys/power/image_mode
cp /extra/req_rb /tmp/jiritsu/a7c2_a6.req
cp /extra/rollback /tmp/jiritsu/a7c2_a6.ard
cp /extra/worker /tmp/jiritsu/libJit.so
/sbin/a6_dlopen_harness.elf V6TORB
(/usr/bin/bootin.elf)
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
for t in {target_list}; do echo "RB_SHA256 $(/sbin/a6_sha256sum "$t")"; done
echo V5_TO_V6_AND_RB_DONE
poweroff -f
'''
    res = _boot_sony_with_libdl(init, entries, timeout_sec=600, log_name='v5_to_v6_upgrade_and_rb.log')
    assert res.saw_power_down and not res.saw_restarting_system and not res.timed_out, res.log[-4000:]
    assert 'V5_TO_V6_AND_RB_DONE' in res.log and 'V6_REAL_BOOTIN' in res.log

    r_up = _extract_a6_res(res.log, 'V5TOV6', up_nonce)
    assert (r_up['status_rc'], r_up['step_failed'], r_up['files_total']) == (0, 0, 73)
    assert (r_up['files_applied'], r_up['files_already_applied'], r_up['files_verified']) == (1, 1, 73)
    assert (r_up['wbi_mode_before'], r_up['wbi_mode_after']) == ('2', '0')

    r_rb = _extract_a6_res(res.log, 'V6TORB', rb_nonce)
    assert (r_rb['status_rc'], r_rb['step_failed'], r_rb['files_total']) == (0, 0, 73)
    assert (r_rb['files_applied'], r_rb['files_already_applied'], r_rb['files_verified']) == (2, 0, 73)
    assert (r_rb['wbi_mode_before'], r_rb['wbi_mode_after']) == ('2', '0')

    v6_obs, rb_obs = {}, {}
    for line in res.log.splitlines():
        if line.startswith('V6_SHA256 '):
            parts = line.split()
            v6_obs[parts[2]] = parts[1]
        elif line.startswith('RB_SHA256 '):
            parts = line.split()
            rb_obs[parts[2]] = parts[1]
    assert len(v6_obs) == 73 and len(rb_obs) == 73
    for rec in manifest['files']:
        assert v6_obs[rec['target']] == rec['patched_sha256'], rec['target']
        assert rb_obs[rec['target']] == rec['live_sha256'], rec['target']
