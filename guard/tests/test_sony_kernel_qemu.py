"""Real Sony A7C2 2.01 vmlinux.bin (Linux 4.9.337-scel+) QEMU kernel tests.

Executes the compiled AArch64 bootin_shim.elf natively inside Sony's unmodified
Linux kernel via Homebrew qemu-system-aarch64 across Scenarios K1-K6.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys

import pytest

GUARD_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(GUARD_DIR / "tools"))

from guest_health import build_mock_im_elf
import ard_tool as at  # noqa: E402
import build_shim  # noqa: E402
import run_sony_kernel_qemu as rk  # noqa: E402

MOCK_BOOTIN_REAL = b"""#!/bin/busybox sh
echo "BOOTIN_REAL_MARKER argv=[$*] usr_appfw=$(cat /usr/lib/appFw.so 2>/dev/null || echo NONE)"
"""

MOCK_SEN_ELF = b"""#!/bin/busybox sh
echo "SEN_ELF_MARKER smode=$(cat /setting/sen/smode 2>/dev/null || echo MISSING)"
"""


@pytest.fixture(scope="module", autouse=True)
def check_qemu_and_build_shim():
    assert rk.QEMU_BIN.exists(), f"Missing {rk.QEMU_BIN}"
    assert rk.DTC_BIN.exists(), f"Missing {rk.DTC_BIN}"
    manifest = build_shim.build()
    assert manifest["elf_bytes"] <= 16384
    return manifest


def _preamble_sh(usr_ro: bool = True) -> str:
    ro_cmd = "mount -o remount,ro /usr" if usr_ro else ":"
    return f"""#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /setting
mount -t tmpfs tmpfs /cp
mount -t tmpfs tmpfs /system
mount -t tmpfs tmpfs /usr
mkdir -p /usr/bin /usr/lib /usr/share/app /setting/a7c2_guard/rollback
cp /staging_shim.elf /usr/bin/bootin.elf
cp /extra/mock_bootin_real.sh /usr/bin/bootin.real.elf
cp /extra/mock_sen.sh /usr/bin/sen.elf
chmod 755 /usr/bin/bootin.elf /usr/bin/bootin.real.elf /usr/bin/sen.elf
[ -f /extra/im.elf ] && cp /extra/im.elf /usr/bin/im.elf
[ -f /extra/orig_appfw ] && cp /extra/orig_appfw /usr/lib/appFw.so
[ -f /extra/mod_appfw ] && cp /extra/mod_appfw /usr/lib/appFw.so
[ -f /extra/mod_cpapp ] && cp /extra/mod_cpapp /cp/cpapp-b.bin
[ -f /extra/mod_avcam ] && cp /extra/mod_avcam /system/av-cam.bin
[ -f /extra/rollback.ard1 ] && cp /extra/rollback.ard1 /setting/a7c2_guard/rollback/rollback.ard1
[ -f /extra/init.state ] && cp /extra/init.state /setting/a7c2_guard/state
[ -f /extra/rescue_once ] && cp /extra/rescue_once /setting/a7c2_guard/rescue_once
{ro_cmd}
"""


def test_k1_sony_kernel_fail_open_missing_and_corrupt_state():
    # (a) Missing GuardState -> Fail-Open preserves argv
    init_a = _preamble_sh(usr_ro=True) + """
echo "UNAME=$(/bin/busybox uname -r)"
rm -f /setting/a7c2_guard/state
(/usr/bin/bootin.elf argA argB)
echo "K1A_RC=$?"
mount -t tmpfs tmpfs /setting 2>/dev/null || true
cp /extra/bad.state /setting/a7c2_guard/state
(/usr/bin/bootin.elf dmode=3)
echo "K1B_RC=$?"
echo "K1_DONE"
poweroff -f
"""
    bad_state = bytearray(at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1).to_bytes())
    bad_state[63] ^= 0xFF
    res = rk.boot_sony_kernel(
        init_a,
        extra_files=[
            ("extra/mock_bootin_real.sh", MOCK_BOOTIN_REAL, 0o755),
            ("extra/mock_sen.sh", MOCK_SEN_ELF, 0o755),
            ("extra/orig_appfw", b"STOCK_APPFW", 0o644),
            ("extra/bad.state", bytes(bad_state), 0o644),
        ],
        timeout_sec=35,
    )
    assert not res.timed_out
    assert res.saw_power_down
    assert "UNAME=4.9.337-scel+" in res.log
    assert "BOOTIN_REAL_MARKER argv=[argA argB] usr_appfw=STOCK_APPFW" in res.log
    assert "BOOTIN_REAL_MARKER argv=[dmode=3] usr_appfw=STOCK_APPFW" in res.log
    assert "K1_DONE" in res.log


def test_k2_sony_kernel_clone_watchdog_health_clear(tmp_path: Path):
    init_st = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=0,
        health_delay_sec=1,
        flags=at.FLAG_WBI_DROP,
    )
    expected_st = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=0,
        rollback_attempts=0,
        max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP,
        health_delay_sec=1,
        last_event=at.EVENT_HEALTH_OK,
        last_errno=0,
        boot_count=1,
    )
    init_sh = _preamble_sh(usr_ro=True) + """
/usr/bin/im.elf &
(/usr/bin/bootin.elf)
echo "K2_PARENT_RC=$?"
sleep 3
if cmp /setting/a7c2_guard/state /extra/expected.state; then
    echo "K2_STATE_EXACT_MATCH"
else
    echo "K2_STATE_MISMATCH"
fi
poweroff -f
"""
    res = rk.boot_sony_kernel(
        init_sh,
        extra_files=[
            ("extra/mock_bootin_real.sh", MOCK_BOOTIN_REAL, 0o755),
            ("extra/mock_sen.sh", MOCK_SEN_ELF, 0o755),
            ("extra/im.elf", build_mock_im_elf(tmp_path), 0o755),
            ("extra/orig_appfw", b"STOCK_APPFW", 0o644),
            ("extra/init.state", init_st.to_bytes(), 0o644),
            ("extra/expected.state", expected_st.to_bytes(), 0o644),
        ],
        timeout_sec=35,
    )
    assert not res.timed_out
    assert res.saw_power_down
    assert "BOOTIN_REAL_MARKER" in res.log
    assert "K2_STATE_EXACT_MATCH" in res.log


def test_k3_sony_kernel_ro_usr_remount_ard1_rollback(tmp_path: Path):
    orig_dir = tmp_path / "orig"
    mod_dir = tmp_path / "mod"
    orig_dir.mkdir()
    mod_dir.mkdir()

    orig_ap = bytes((i * 19) & 0xFF for i in range(10000))
    orig_cp = bytes((i * 31) & 0xFF for i in range(6000))
    orig_av = bytes((i * 47) & 0xFF for i in range(5000))

    mod_ap = bytearray(orig_ap)
    mod_ap[400:464] = b"ASPECT_PATCH" * 5 + b"XXXX"
    mod_ap.extend(b"\xaa" * 4096)  # appended tail to be removed by ftruncate!
    mod_cp = bytearray(orig_cp)
    mod_cp[128:160] = b"\x01\x02\x03\x04" * 8
    mod_av = bytearray(orig_av)
    mod_av[1000:1032] = b"\x5a" * 32

    (orig_dir / "appFw.so").write_bytes(orig_ap)
    (orig_dir / "cpapp-b.bin").write_bytes(orig_cp)
    (orig_dir / "av-cam.bin").write_bytes(orig_av)
    (mod_dir / "appFw.so").write_bytes(mod_ap)
    (mod_dir / "cpapp-b.bin").write_bytes(mod_cp)
    (mod_dir / "av-cam.bin").write_bytes(mod_av)

    ard_path = tmp_path / "rollback.ard1"
    at.pack_ard(
        [
            at.ArdInputSpec("/usr/lib/appFw.so", orig_dir / "appFw.so", mod_dir / "appFw.so", 0),
            at.ArdInputSpec("/cp/cpapp-b.bin", orig_dir / "cpapp-b.bin", mod_dir / "cpapp-b.bin", 0),
            at.ArdInputSpec("/system/av-cam.bin", orig_dir / "av-cam.bin", mod_dir / "av-cam.bin", 0),
        ],
        ard_path,
    )

    init_st = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP)
    expected_st = at.GuardState(
        mode=at.MODE_ROLLED_BACK,
        boot_pending=0,
        rollback_attempts=0,
        max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP,
        health_delay_sec=25,
        last_event=at.EVENT_ROLLED_BACK,
        last_errno=0,
        boot_count=1,
    )

    init_sh = _preamble_sh(usr_ro=True) + """
echo "BEFORE_USR_TOUCH:"
if touch /usr/ro_probe 2>/dev/null; then
    echo "ERR_USR_NOT_RO_BEFORE"
else
    echo "USR_CONFIRMED_RO_BEFORE"
fi
(/usr/bin/bootin.elf)
echo "K3_RC=$?"
echo "USR_MOUNT_LINE=$(grep ' /usr ' /proc/mounts)"
if touch /usr/ro_probe_after 2>/dev/null; then
    echo "ERR_USR_LEFT_RW_AFTER"
else
    echo "USR_CONFIRMED_RO_AFTER"
fi
if cmp /usr/lib/appFw.so /extra/orig_ap_cmp && \
   cmp /cp/cpapp-b.bin /extra/orig_cp_cmp && \
   cmp /system/av-cam.bin /extra/orig_av_cmp; then
    echo "K3_FILES_EXACT_MATCH"
else
    echo "K3_FILES_MISMATCH"
fi
if cmp /setting/a7c2_guard/state /extra/expected.state; then
    echo "K3_STATE_EXACT_MATCH"
else
    echo "K3_STATE_MISMATCH"
fi
poweroff -f
"""
    res = rk.boot_sony_kernel(
        init_sh,
        extra_files=[
            ("extra/mock_bootin_real.sh", b"#!/bin/busybox sh\necho BOOTIN_REAL_OK\n", 0o755),
            ("extra/mock_sen.sh", MOCK_SEN_ELF, 0o755),
            ("extra/mod_appfw", bytes(mod_ap), 0o644),
            ("extra/mod_cpapp", bytes(mod_cp), 0o644),
            ("extra/mod_avcam", bytes(mod_av), 0o644),
            ("extra/orig_ap_cmp", orig_ap, 0o644),
            ("extra/orig_cp_cmp", orig_cp, 0o644),
            ("extra/orig_av_cmp", orig_av, 0o644),
            ("extra/rollback.ard1", ard_path.read_bytes(), 0o644),
            ("extra/init.state", init_st.to_bytes(), 0o644),
            ("extra/expected.state", expected_st.to_bytes(), 0o644),
        ],
        timeout_sec=35,
    )
    assert not res.timed_out
    assert res.saw_power_down
    assert "USR_CONFIRMED_RO_BEFORE" in res.log
    assert "USR_CONFIRMED_RO_AFTER" in res.log
    assert "K3_FILES_EXACT_MATCH" in res.log
    assert "K3_STATE_EXACT_MATCH" in res.log
    assert "BOOTIN_REAL_OK" in res.log


def test_k4_sony_kernel_sys_reboot_restart(tmp_path: Path):
    orig = b"ORIGINAL_DATA_" * 100
    mod = b"CORRUPTED_BY_MOD_" * 80
    (tmp_path / "orig.bin").write_bytes(orig)
    (tmp_path / "mod.bin").write_bytes(mod)
    ard_path = tmp_path / "rb.ard1"
    at.pack_ard([at.ArdInputSpec("/usr/lib/appFw.so", tmp_path / "orig.bin", tmp_path / "mod.bin")], ard_path)

    init_st = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=1,
        flags=at.FLAG_WBI_DROP | at.FLAG_REBOOT_ON_ROLLBACK,
    )
    init_sh = _preamble_sh(usr_ro=True) + """
/usr/bin/bootin.elf
echo "SHOULD_NOT_REACH_AFTER_REBOOT"
"""
    res = rk.boot_sony_kernel(
        init_sh,
        extra_files=[
            ("extra/mock_bootin_real.sh", b"#!/bin/busybox sh\necho SHOULD_NOT_EXEC_REAL\n", 0o755),
            ("extra/mock_sen.sh", MOCK_SEN_ELF, 0o755),
            ("extra/mod_appfw", mod, 0o644),
            ("extra/rollback.ard1", ard_path.read_bytes(), 0o644),
            ("extra/init.state", init_st.to_bytes(), 0o644),
        ],
        timeout_sec=35,
        stop_on_restart_banner=True,
    )
    assert not res.timed_out
    assert res.saw_restarting_system
    assert "SHOULD_NOT_REACH_AFTER_REBOOT" not in res.log


def test_k5_sony_kernel_software_fastboot_double_crash_and_rescue_once():
    # (a) Double crash: boot_pending=2 -> arms /setting/sen/smode="UU", one-shot dmode=1, next boot passes cleanly
    st_dbl = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=2)
    init_a = _preamble_sh(usr_ro=True) + """
(/usr/bin/bootin.elf)
sleep 1
(/usr/bin/bootin.elf follow_up)
[ ! -e /setting/sen/smode ] && [ ! -e /setting/a7c2_guard/sen_armed ] && echo "K5A_DISARMED_OK=1"
cmp /extra/recovery.state /setting/a7c2_guard/state && echo "K5A_RECOVERY_REQUIRED"
poweroff -f
"""
    res_a = rk.boot_sony_kernel(
        init_a,
        extra_files=[
            ("extra/mock_bootin_real.sh", MOCK_BOOTIN_REAL, 0o755),
            ("extra/mock_sen.sh", MOCK_SEN_ELF, 0o755),
            ("extra/orig_appfw", b"STOCK_APPFW", 0o644),
            ("extra/init.state", st_dbl.to_bytes(), 0o644),
            ("extra/recovery.state", at.GuardState(
                mode=at.MODE_RECOVERY_REQUIRED, boot_count=1,
                last_event=at.EVENT_FASTBOOT_DOUBLE_CRASH,
            ).to_bytes(), 0o644),
        ],
        timeout_sec=35,
    )
    assert not res_a.timed_out
    assert res_a.saw_power_down
    assert "SEN_ELF_MARKER smode=UU" in res_a.log
    assert "BOOTIN_REAL_MARKER argv=[dmode=1]" in res_a.log
    assert "BOOTIN_REAL_MARKER argv=[follow_up]" in res_a.log
    assert "K5A_DISARMED_OK=1" in res_a.log
    assert "K5A_RECOVERY_REQUIRED" in res_a.log

    # (b) Manual rescue_once trigger: consumed & unlinked atomically, arms "UU", next boot cleans up
    st_dis = at.GuardState(mode=at.MODE_DISABLED, boot_pending=0)
    init_b = _preamble_sh(usr_ro=True) + """
(/usr/bin/bootin.elf)
sleep 1
if [ -e /setting/a7c2_guard/rescue_once ]; then
    echo "ERR_TRIGGER_NOT_UNLINKED"
else
    echo "TRIGGER_UNLINKED_OK"
fi
(/usr/bin/bootin.elf post_rescue)
[ ! -e /setting/sen/smode ] && echo "K5B_DISARMED_OK=1"
poweroff -f
"""
    res_b = rk.boot_sony_kernel(
        init_b,
        extra_files=[
            ("extra/mock_bootin_real.sh", MOCK_BOOTIN_REAL, 0o755),
            ("extra/mock_sen.sh", MOCK_SEN_ELF, 0o755),
            ("extra/orig_appfw", b"STOCK_APPFW", 0o644),
            ("extra/init.state", st_dis.to_bytes(), 0o644),
            ("extra/rescue_once", b"RESCUE\n", 0o644),
        ],
        timeout_sec=35,
    )
    assert not res_b.timed_out
    assert res_b.saw_power_down
    assert "SEN_ELF_MARKER smode=UU" in res_b.log
    assert "BOOTIN_REAL_MARKER argv=[dmode=1]" in res_b.log
    assert "BOOTIN_REAL_MARKER argv=[post_rescue]" in res_b.log
    assert "TRIGGER_UNLINKED_OK" in res_b.log
    assert "K5B_DISARMED_OK=1" in res_b.log


def test_k6_sony_kernel_real_vfat_sd_bmf1_ms_bind(tmp_path: Path):
    sd_payload = b"SD_BIND_235_ASPECT_APPFW_PAYLOAD_" * 16
    sd_src = tmp_path / "sd_appfw.bin"
    sd_src.write_bytes(sd_payload)
    bmf_path = tmp_path / "bind.bmf1"
    at.pack_bmf([at.BmfInputSpec("usr/lib/appFw.so", "/usr/lib/appFw.so", sd_src)], bmf_path)

    st_bind = at.GuardState(mode=at.MODE_SD_BIND, boot_pending=0, flags=at.FLAG_SKIP_HEALTH_CHILD)
    init_sh = _preamble_sh(usr_ro=True) + """
mknod /dev/mmca1 b 1 1
/sbin/mkdosfs /dev/mmca1
mkdir -p /tmp/prep
mount -t vfat /dev/mmca1 /tmp/prep
mkdir -p /tmp/prep/a7c2_mod/usr/lib
cp /extra/sd_appfw /tmp/prep/a7c2_mod/usr/lib/appFw.so
cp /extra/bind.bmf1 /tmp/prep/a7c2_mod/bind.bmf1
sync
umount /tmp/prep

echo "BEFORE_BIND=$(cat /usr/lib/appFw.so)"
(/usr/bin/bootin.elf)
echo "AFTER_BIND=$(cat /usr/lib/appFw.so)"
umount /usr/lib/appFw.so
echo "AFTER_UMOUNT=$(cat /usr/lib/appFw.so)"
poweroff -f
"""
    res = rk.boot_sony_kernel(
        init_sh,
        extra_files=[
            ("extra/mock_bootin_real.sh", MOCK_BOOTIN_REAL, 0o755),
            ("extra/mock_sen.sh", MOCK_SEN_ELF, 0o755),
            ("extra/orig_appfw", b"STOCK_UNDERLYING_APPFW", 0o644),
            ("extra/sd_appfw", sd_payload, 0o644),
            ("extra/bind.bmf1", bmf_path.read_bytes(), 0o644),
            ("extra/init.state", st_bind.to_bytes(), 0o644),
        ],
        timeout_sec=35,
    )
    assert not res.timed_out
    assert res.saw_power_down
    assert "BEFORE_BIND=STOCK_UNDERLYING_APPFW" in res.log
    expected_prefix = sd_payload.decode("ascii")
    assert f"BOOTIN_REAL_MARKER argv=[] usr_appfw={expected_prefix}" in res.log
    assert f"AFTER_BIND={expected_prefix}" in res.log
    assert "AFTER_UMOUNT=STOCK_UNDERLYING_APPFW" in res.log


def test_k7_sony_kernel_watchdog_im_elf_health_and_timeout_rollback(tmp_path: Path):
    im_bytes = build_mock_im_elf(tmp_path)
    orig_ap = b"STOCK_APPFW_" * 512
    mod_ap = b"PATCH_APPFW_" * 512
    (tmp_path / "orig.so").write_bytes(orig_ap)
    (tmp_path / "mod.so").write_bytes(mod_ap)
    ard_path = tmp_path / "rb.ard1"
    at.pack_ard([at.ArdInputSpec("/usr/lib/appFw.so", tmp_path / "orig.so", tmp_path / "mod.so")], ard_path)

    # (a) Healthy im.elf mapping /usr/lib/appFw.so -> watchdog commits EVENT_HEALTH_OK
    st_ok = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0, health_delay_sec=1, flags=at.FLAG_WBI_DROP)
    exp_ok = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=0,
        rollback_attempts=0,
        max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP,
        health_delay_sec=1,
        last_event=at.EVENT_HEALTH_OK,
        last_errno=0,
        boot_count=1,
    )
    mock_bootin_ok = b"#!/bin/busybox sh\n/usr/bin/im.elf &\necho BOOTIN_OK_LAUNCHED\n"
    init_ok = _preamble_sh(usr_ro=True) + """
(/usr/bin/bootin.elf)
sleep 3
if cmp /setting/a7c2_guard/state /extra/expected.state; then
    echo "K7A_HEALTHY_EXACT_MATCH"
else
    echo "K7A_STATE_MISMATCH"
fi
poweroff -f
"""
    res_ok = rk.boot_sony_kernel(
        init_ok,
        extra_files=[
            ("extra/mock_bootin_real.sh", mock_bootin_ok, 0o755),
            ("extra/mock_sen.sh", MOCK_SEN_ELF, 0o755),
            ("extra/im.elf", im_bytes, 0o755),
            ("extra/mod_appfw", mod_ap, 0o644),
            ("extra/init.state", st_ok.to_bytes(), 0o644),
            ("extra/expected.state", exp_ok.to_bytes(), 0o644),
        ],
        timeout_sec=35,
    )
    assert not res_ok.timed_out
    assert res_ok.saw_power_down
    assert "BOOTIN_OK_LAUNCHED" in res_ok.log
    assert "K7A_HEALTHY_EXACT_MATCH" in res_ok.log

    # (b) Hung/absent im.elf while /usr/bin/im.elf is staged -> watchdog rolls back & triggers reboot
    st_bad = at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0, health_delay_sec=1, flags=at.FLAG_WBI_DROP)
    init_bad = _preamble_sh(usr_ro=True) + """
(/usr/bin/bootin.elf)
sleep 12
echo "K7B_SHOULD_HAVE_REBOOTED"
poweroff -f
"""
    res_bad = rk.boot_sony_kernel(
        init_bad,
        extra_files=[
            ("extra/mock_bootin_real.sh", b"#!/bin/busybox sh\necho HUNG_NO_IM_ELF\n", 0o755),
            ("extra/mock_sen.sh", MOCK_SEN_ELF, 0o755),
            ("extra/im.elf", im_bytes, 0o755),
            ("extra/mod_appfw", mod_ap, 0o644),
            ("extra/rollback.ard1", ard_path.read_bytes(), 0o644),
            ("extra/init.state", st_bad.to_bytes(), 0o644),
        ],
        timeout_sec=35,
        stop_on_restart_banner=True,
    )
    assert not res_bad.timed_out
    assert res_bad.saw_restarting_system
    assert "HUNG_NO_IM_ELF" in res_bad.log
    assert "K7B_SHOULD_HAVE_REBOOTED" not in res_bad.log
