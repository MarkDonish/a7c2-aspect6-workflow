"""Full 9-scenario Unicorn AArch64 crash-simulation suite executing compiled bootin_shim.elf."""
from __future__ import annotations

import errno
import hashlib
from pathlib import Path
import sys

import pytest

GUARD_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(GUARD_DIR / "tools"))
sys.path.insert(0, str(GUARD_DIR / "tests"))

import ard_tool as at  # noqa: E402
import build_shim  # noqa: E402
from arm64_sandbox import Arm64ShimSandbox, MS_RDONLY, MS_REMOUNT  # noqa: E402

SHIM_ELF = GUARD_DIR / "build/bootin_shim.elf"


@pytest.fixture(scope="module", autouse=True)
def built_shim():
    manifest = build_shim.build()
    assert manifest["elf_bytes"] <= 16384
    return manifest


def _init_cam_root(tmp_path: Path) -> Path:
    root = tmp_path / "cam"
    for d in ("usr/bin", "usr/lib", "cp", "setting/a7c2_guard/rollback", "sys/power", "tmp"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "sys/power/image_drop").write_text("0\n")
    (root / "sys/power/image_mode").write_text("2\n")
    return root


def _add_healthy_process(root: Path) -> None:
    (root / "usr/bin/im.elf").write_bytes(b"ELF")
    proc_pid = root / "proc/505"
    proc_pid.mkdir(parents=True)
    (proc_pid / "exe").hardlink_to(root / "usr/bin/im.elf")
    (proc_pid / "status").write_text("Name:\tOsalMainTask\nState:\tS (sleeping)\n")
    (proc_pid / "maps").write_text("7f80000000-7f81000000 r-xp 00000000 b3:07 123 /usr/lib/appFw.so\n")


@pytest.mark.parametrize("case", ["missing-im", "missing-proc", "truncated-state", "wrong-map", "different-executable"])
def test_unreadable_health_inputs_do_not_commit(tmp_path: Path, case: str):
    root = _init_cam_root(tmp_path)
    _add_healthy_process(root)
    if case == "missing-im":
        (root / "usr/bin/im.elf").unlink()
    elif case == "missing-proc":
        (root / "proc").rename(root / "unmounted-proc")
    elif case == "truncated-state":
        (root / "proc/505/status").write_text("Name:\tim.elf\nState:\t")
    elif case == "different-executable":
        (root / "proc/505/exe").unlink()
        (root / "proc/505/exe").write_bytes(b"ELF")
    else:
        (root / "proc/505/maps").write_text("7f80000000-7f81000000 r-xp 00000000 b3:07 123 /usr/lib/appFw.so.bak\n")
    _write_state(root, at.GuardState(mode=at.MODE_FLASH_DELTA, health_delay_sec=1))
    result = Arm64ShimSandbox(SHIM_ELF, root).run(run_children=True)
    state = _read_state(root)
    assert (state.boot_pending, state.last_event) == (1, at.EVENT_ROLLBACK_FAILED)
    assert result.child_runs[0].outcome == "reboot"


def _read_state(root: Path) -> at.GuardState:
    return at.GuardState.from_bytes((root / "setting/a7c2_guard/state").read_bytes())


def _write_state(root: Path, st: at.GuardState) -> None:
    p = root / "setting/a7c2_guard/state"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(st.to_bytes())


# 1. Fail-Open: missing state
def test_01_fail_open_missing_state(tmp_path: Path):
    root = _init_cam_root(tmp_path)
    sb = Arm64ShimSandbox(SHIM_ELF, root)
    res = sb.run(argv=["/usr/bin/bootin.elf", "foo=bar"], envp=["A=1", "B=2"])
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert res.exec_argv == ["/usr/bin/bootin.elf", "foo=bar"]
    assert res.exec_envp == ["A=1", "B=2"]
    assert res.flash_writes == []


# 2. Fail-Open: corrupted state CRC / magic
def test_02_fail_open_corrupt_state(tmp_path: Path):
    root = _init_cam_root(tmp_path)
    bad = bytearray(at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1).to_bytes())
    bad[63] ^= 0xFF
    (root / "setting/a7c2_guard/state").write_bytes(bytes(bad))

    sb = Arm64ShimSandbox(SHIM_ELF, root)
    res = sb.run(argv=["/usr/bin/bootin.elf"])
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert res.flash_writes == []


@pytest.mark.parametrize("corrupt", [False, True])
def test_unreadable_state_never_clears_orphan_transaction(tmp_path: Path, corrupt: bool):
    root = _init_cam_root(tmp_path)
    _add_healthy_process(root)
    marker = root / "setting/a7c2_guard/forward.ard1"
    marker.write_bytes(b"unresolved")
    state = root / "setting/a7c2_guard/state"
    if corrupt:
        bad = bytearray(at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1).to_bytes())
        bad[-1] ^= 1
        state.write_bytes(bad)
    result = Arm64ShimSandbox(SHIM_ELF, root).run(run_children=True)
    assert result.outcome == "execve" and result.child_runs == [] and result.flash_writes == []
    assert marker.read_bytes() == b"unresolved"
    if corrupt:
        assert state.read_bytes() == bad
    else:
        assert not state.exists()


# 3. DISABLED pass-through preserving original argv & envp (0 flash writes)
def test_03_disabled_passthrough(tmp_path: Path):
    root = _init_cam_root(tmp_path)
    _write_state(root, at.GuardState(mode=at.MODE_DISABLED, boot_pending=0))

    sb = Arm64ShimSandbox(SHIM_ELF, root)
    res = sb.run(argv=["/usr/bin/bootin.elf", "dmode=3"], envp=["FOO=BAR"])
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert res.exec_argv == ["/usr/bin/bootin.elf", "dmode=3"]
    assert res.exec_envp == ["FOO=BAR"]
    assert res.flash_writes == []


# 4. Track B (FLASH_DELTA) armed boot + Watchdog child clearing boot_pending=0
def test_04_flash_delta_armed_and_health_clear(tmp_path: Path):
    root = _init_cam_root(tmp_path)
    _add_healthy_process(root)
    _write_state(root, at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0, health_delay_sec=25))

    sb = Arm64ShimSandbox(SHIM_ELF, root)
    res = sb.run(run_children=True)
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert len(res.child_runs) == 1
    assert res.child_runs[0].outcome == "exit"
    assert res.child_runs[0].exit_code == 0
    assert res.child_runs[0].nanosleeps == [5, 1]

    final_st = _read_state(root)
    assert final_st.boot_pending == 0
    assert final_st.rollback_attempts == 0
    assert final_st.last_event == 5  # EVENT_HEALTH_OK
    assert final_st.boot_count == 1


# 5. Crash recovery (boot_pending=1): Reverse-Delta + rw->ro remount + WBI2 drop + reboot
def test_05_crash_recovery_reverse_delta_wbi_reboot(tmp_path: Path):
    root = _init_cam_root(tmp_path)
    orig_dir = tmp_path / "orig"
    mod_dir = tmp_path / "mod"
    orig_dir.mkdir()
    mod_dir.mkdir()

    # Original files (live before aspect mod)
    orig_ap = bytes((i * 17) & 0xFF for i in range(12000))
    orig_cp = bytes((i * 29) & 0xFF for i in range(8192))
    orig_av = bytes((i * 43) & 0xFF for i in range(6000))
    (orig_dir / "appFw.so").write_bytes(orig_ap)
    (orig_dir / "cpapp-b.bin").write_bytes(orig_cp)
    (orig_dir / "av-cam.bin").write_bytes(orig_av)

    # Modified files (with table edits + appended segment on appFw.so)
    mod_ap = bytearray(orig_ap)
    mod_ap[512:560] = b"MODIFIED" * 6
    mod_ap.extend(b"\xee" * 4096)
    mod_cp = bytearray(orig_cp)
    mod_cp[128:144] = b"\x01\x02\x03\x04" * 4
    mod_av = bytearray(orig_av)
    mod_av[2000:2032] = b"\xfe" * 32

    (mod_dir / "appFw.so").write_bytes(mod_ap)
    (mod_dir / "cpapp-b.bin").write_bytes(mod_cp)
    (mod_dir / "av-cam.bin").write_bytes(mod_av)

    (root / "usr/lib/appFw.so").write_bytes(mod_ap)
    (root / "cp/cpapp-b.bin").write_bytes(mod_cp)
    (root / "system").mkdir(parents=True, exist_ok=True)
    (root / "system/av-cam.bin").write_bytes(mod_av)

    at.pack_ard(
        [
            at.ArdInputSpec("/usr/lib/appFw.so", orig_dir / "appFw.so", mod_dir / "appFw.so", at.ARD_ENTRY_REQUIRES_REBOOT),
            at.ArdInputSpec("/cp/cpapp-b.bin", orig_dir / "cpapp-b.bin", mod_dir / "cpapp-b.bin", at.ARD_ENTRY_REQUIRES_REBOOT),
            at.ArdInputSpec("/system/av-cam.bin", orig_dir / "av-cam.bin", mod_dir / "av-cam.bin", 0),
        ],
        root / "setting/a7c2_guard/rollback/rollback.ard1",
    )
    _write_state(
        root,
        at.GuardState(
            mode=at.MODE_FLASH_DELTA,
            boot_pending=1,
            flags=at.FLAG_WBI_DROP | at.FLAG_REBOOT_ON_ROLLBACK,
        ),
    )

    sb = Arm64ShimSandbox(SHIM_ELF, root)
    res = sb.run(run_children=False)
    assert res.outcome == "reboot"
    assert res.reboot_cmd == 0x01234567
    assert res.usr_ro_final is True  # Assert /usr remounted back RO!
    assert (root / "sys/power/image_drop").read_bytes() == b"1\n"
    assert (root / "sys/power/image_mode").read_bytes() == b"0\n"

    assert hashlib.sha256((root / "usr/lib/appFw.so").read_bytes()).digest() == hashlib.sha256(orig_ap).digest()
    assert hashlib.sha256((root / "cp/cpapp-b.bin").read_bytes()).digest() == hashlib.sha256(orig_cp).digest()
    assert hashlib.sha256((root / "system/av-cam.bin").read_bytes()).digest() == hashlib.sha256(orig_av).digest()

    st_after = _read_state(root)
    assert st_after.mode == at.MODE_ROLLED_BACK
    assert st_after.boot_pending == 0
    assert st_after.rollback_attempts == 0
    assert st_after.last_event == 7  # EVENT_ROLLED_BACK


# 6. Mid-Rollback Power-Cut Idempotency
def test_06_mid_rollback_power_cut_idempotent_retry(tmp_path: Path):
    root = _init_cam_root(tmp_path)
    orig_dir = tmp_path / "orig"
    mod_dir = tmp_path / "mod"
    orig_dir.mkdir()
    mod_dir.mkdir()

    orig1 = b"ORIG_FILE_1_" * 600  # > 4 KiB -> multiple chunks/pwrites
    orig2 = b"ORIG_FILE_2_" * 600
    mod1 = bytearray(orig1)
    mod1[0:4] = b"BAD1"
    mod1[5000:5008] = b"BAD1TAIL"
    mod2 = bytearray(orig2)
    mod2[0:4] = b"BAD2"
    mod2[5000:5008] = b"BAD2TAIL"

    (orig_dir / "f1.so").write_bytes(orig1)
    (orig_dir / "f2.bin").write_bytes(orig2)
    (mod_dir / "f1.so").write_bytes(mod1)
    (mod_dir / "f2.bin").write_bytes(mod2)
    (root / "usr/lib/f1.so").write_bytes(mod1)
    (root / "cp/f2.bin").write_bytes(mod2)

    at.pack_ard(
        [
            at.ArdInputSpec("/usr/lib/f1.so", orig_dir / "f1.so", mod_dir / "f1.so"),
            at.ArdInputSpec("/cp/f2.bin", orig_dir / "f2.bin", mod_dir / "f2.bin"),
        ],
        root / "setting/a7c2_guard/rollback/rollback.ard1",
    )
    _write_state(
        root,
        at.GuardState(
            mode=at.MODE_FLASH_DELTA,
            boot_pending=1,
            max_rollback_retry=2,
            flags=at.FLAG_WBI_DROP | at.FLAG_REBOOT_ON_ROLLBACK,
        ),
    )

    # Boot 1: simulate battery pull after the 2nd pwrite (halfway through rollback!)
    sb1 = Arm64ShimSandbox(SHIM_ELF, root, fail_after_target_pwrite=2)
    res1 = sb1.run(run_children=False)
    assert res1.outcome == "power_cut"
    st_mid = _read_state(root)
    assert st_mid.boot_pending == 1
    assert st_mid.rollback_attempts == 1

    # Boot 2: power back on -> retries (1 < max_retry=2) and restores 100% cleanly!
    sb2 = Arm64ShimSandbox(SHIM_ELF, root)
    res2 = sb2.run(run_children=False)
    assert res2.outcome == "reboot"
    assert res2.usr_ro_final is True
    assert hashlib.sha256((root / "usr/lib/f1.so").read_bytes()).digest() == hashlib.sha256(orig1).digest()
    assert hashlib.sha256((root / "cp/f2.bin").read_bytes()).digest() == hashlib.sha256(orig2).digest()
    assert _read_state(root).mode == at.MODE_ROLLED_BACK


# 7. Double-Crash (boot_pending=2) AND Corrupt-ARD1 escalation -> One-Shot Layer 3 Software Fastboot
def test_07_double_crash_and_corrupt_ard_software_fastboot(tmp_path: Path):
    # (a) boot_pending >= 2 -> retains unresolved status and clears pending (one-shot rescue) + provisions UU
    root_a = _init_cam_root(tmp_path / "a")
    _write_state(root_a, at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=2))
    res_a = Arm64ShimSandbox(SHIM_ELF, root_a).run(run_children=True)
    assert res_a.outcome == "execve"
    assert res_a.exec_path == "/usr/bin/bootin.real.elf"
    assert res_a.exec_argv == ["bootin.elf", "dmode=1"]
    assert len(res_a.child_runs) == 1
    assert res_a.child_runs[0].exec_path == "/usr/bin/sen.elf"
    assert (root_a / "setting/sen/smode").read_bytes() == b"UU"
    assert (root_a / "setting/a7c2_guard/sen_armed").read_bytes() == b"1"
    st_a = _read_state(root_a)
    assert st_a.mode == at.MODE_RECOVERY_REQUIRED
    assert st_a.boot_pending == 0
    assert st_a.last_event == 9  # EVENT_FASTBOOT_DOUBLE_CRASH

    # Next cold boot after rescue does NOT loop; cleans /setting/sen/smode and boots normally
    res_a2 = Arm64ShimSandbox(SHIM_ELF, root_a).run(argv=["/usr/bin/bootin.elf"], run_children=False)
    assert res_a2.outcome == "execve"
    assert res_a2.exec_path == "/usr/bin/bootin.real.elf"
    assert res_a2.exec_argv == ["/usr/bin/bootin.elf"]
    assert not (root_a / "setting/sen/smode").exists()
    assert not (root_a / "setting/sen").exists()
    assert not (root_a / "setting/a7c2_guard/sen_armed").exists()

    # (b) boot_pending == 1 with corrupt rollback.ard1:
    # retry 1 -> fail-open preserving retry; retry 2 -> one-shot rescue; boot 3 -> clean pass-through
    root_b = _init_cam_root(tmp_path / "b")
    (root_b / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(b"CORRUPT_ARD")
    _write_state(root_b, at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1, max_rollback_retry=2))

    res_b1 = Arm64ShimSandbox(SHIM_ELF, root_b).run(argv=["/usr/bin/bootin.elf"], run_children=True)
    assert res_b1.outcome == "execve"
    assert res_b1.exec_path == "/usr/bin/bootin.real.elf"
    assert res_b1.exec_argv == ["/usr/bin/bootin.elf"]
    assert res_b1.child_runs == []
    st_b1 = _read_state(root_b)
    assert (st_b1.mode, st_b1.boot_pending, st_b1.rollback_attempts, st_b1.last_event) == (
        at.MODE_FLASH_DELTA, 1, 1, 8,  # EVENT_ROLLBACK_FAILED
    )

    res_b2 = Arm64ShimSandbox(SHIM_ELF, root_b).run(run_children=True)
    assert res_b2.outcome == "execve"
    assert res_b2.exec_path == "/usr/bin/bootin.real.elf"
    assert res_b2.exec_argv == ["bootin.elf", "dmode=1"]
    assert len(res_b2.child_runs) == 1
    assert res_b2.child_runs[0].exec_path == "/usr/bin/sen.elf"
    assert (root_b / "setting/sen/smode").read_bytes() == b"UU"
    st_b2 = _read_state(root_b)
    assert (st_b2.mode, st_b2.boot_pending, st_b2.rollback_attempts, st_b2.last_event) == (
        at.MODE_RECOVERY_REQUIRED, 0, 2, 8,
    )

    res_b3 = Arm64ShimSandbox(SHIM_ELF, root_b).run(argv=["/usr/bin/bootin.elf"], run_children=False)
    assert res_b3.outcome == "execve"
    assert res_b3.exec_argv == ["/usr/bin/bootin.elf"]
    assert not (root_b / "setting/sen/smode").exists()
    assert _read_state(root_b) == st_b2


# 8. Manual Rescue Trigger (rescue_once) -> atomically unlinks trigger, arms UU & enters Software Fastboot
def test_08_manual_rescue_trigger(tmp_path: Path):
    root = _init_cam_root(tmp_path)
    trigger = root / "setting/a7c2_guard/rescue_once"
    trigger.write_text("RESCUE\n")
    _write_state(root, at.GuardState(mode=at.MODE_DISABLED, boot_pending=0))

    res = Arm64ShimSandbox(SHIM_ELF, root).run(run_children=True)
    assert not trigger.exists()
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert res.exec_argv == ["bootin.elf", "dmode=1"]
    assert len(res.child_runs) == 1
    assert res.child_runs[0].exec_path == "/usr/bin/sen.elf"
    assert (root / "setting/sen/smode").read_bytes() == b"UU"
    assert _read_state(root).last_event == 11  # EVENT_FASTBOOT_RESCUE_TRIGGER

    res2 = Arm64ShimSandbox(SHIM_ELF, root).run(argv=["/usr/bin/bootin.elf"], run_children=False)
    assert res2.exec_argv == ["/usr/bin/bootin.elf"]
    assert not (root / "setting/sen/smode").exists()


# 9. Track A (SD_BIND): SD present vs SD pulled (-ENODEV) + crash-skip rollback
def test_09_sd_bind_mount_fail_open_and_crash_skip(tmp_path: Path):
    root = _init_cam_root(tmp_path)
    sd = tmp_path / "sd_card"
    mod_file = sd / "a7c2_mod/usr/lib/appFw.so"
    mod_file.parent.mkdir(parents=True, exist_ok=True)
    mod_file.write_bytes(b"SD_MODIFIED_APPFW" * 100)
    at.pack_bmf(
        [at.BmfInputSpec("usr/lib/appFw.so", "/usr/lib/appFw.so", mod_file)],
        sd / "a7c2_mod/bind.bmf1",
    )

    # (a) SD pulled (-ENODEV) -> clean Fail-Open stock boot with ZERO flash writes!
    _write_state(root, at.GuardState(mode=at.MODE_SD_BIND, boot_pending=0))
    res_no_sd = Arm64ShimSandbox(SHIM_ELF, root, sd_root_dir=None).run(run_children=True)
    assert res_no_sd.outcome == "execve"
    assert res_no_sd.exec_path == "/usr/bin/bootin.real.elf"
    assert res_no_sd.bind_mounts == {}
    assert res_no_sd.flash_writes == []
    assert res_no_sd.child_runs == []

    # (b) SD present & valid BMF1 -> SHA-256 verified + MS_BIND + armed boot_pending=1 (simulate battery pull!)
    res_with_sd = Arm64ShimSandbox(SHIM_ELF, root, sd_root_dir=sd).run(run_children=False)
    assert res_with_sd.outcome == "execve"
    assert res_with_sd.exec_path == "/usr/bin/bootin.real.elf"
    assert res_with_sd.bind_mounts == {"/usr/lib/appFw.so": "/tmp/a7c2_sd/a7c2_mod/usr/lib/appFw.so"}
    assert _read_state(root).boot_pending == 1

    # (c) Crash after SD bind (boot_pending=1) -> skips SD mount cleanly with ZERO target flash writes!
    res_skip = Arm64ShimSandbox(SHIM_ELF, root, sd_root_dir=sd).run(run_children=False)
    assert res_skip.outcome == "execve"
    assert res_skip.exec_path == "/usr/bin/bootin.real.elf"
    assert res_skip.bind_mounts == {}
    st_skip = _read_state(root)
    assert st_skip.mode == at.MODE_ROLLED_BACK
    assert st_skip.boot_pending == 0
    assert st_skip.last_event == 6  # EVENT_SD_BIND_SKIPPED


@pytest.mark.parametrize("busy_attempts", [1, 2], ids=["transient", "persistent"])
def test_rollback_restored_bytes_but_ro_remount_busy(tmp_path: Path, busy_attempts: int):
    root = _init_cam_root(tmp_path)
    before = tmp_path / "before"
    after = root / "usr/lib/appFw.so"
    before.write_bytes(b"original")
    after.write_bytes(b"patched!")
    at.pack_ard(
        [at.ArdInputSpec("/usr/lib/appFw.so", before, after)],
        root / "setting/a7c2_guard/rollback/rollback.ard1",
    )
    _write_state(root, at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1))

    result = Arm64ShimSandbox(
        SHIM_ELF, root, usr_ro_remount_busy_attempts=busy_attempts,
    ).run()

    assert after.read_bytes() == before.read_bytes()
    assert len(result.mount_calls) == 3
    assert result.mount_calls[1][3] == result.mount_calls[2][3] == MS_REMOUNT | MS_RDONLY | 16 | 1024
    state = _read_state(root)
    if busy_attempts == 1:
        assert result.usr_ro_final is True
        assert (state.mode, state.boot_pending, state.last_event, state.last_errno) == (
            at.MODE_ROLLED_BACK, 0, at.EVENT_ROLLED_BACK, 0,
        )
        return

    assert result.usr_ro_final is False
    assert (state.mode, state.boot_pending, state.rollback_attempts, state.last_event, state.last_errno) == (
        at.MODE_FLASH_DELTA, 1, 1, at.EVENT_ROLLBACK_FAILED, -errno.EBUSY,
    )
    assert result.exec_argv == ["/usr/bin/bootin.elf"]

    # Second persistent -EBUSY (with target needing write) exhausts max_rollback_retry=2 -> one-shot Layer 3 rescue with UU
    after.write_bytes(b"patched!")
    result2 = Arm64ShimSandbox(
        SHIM_ELF, root, usr_ro_remount_busy_attempts=2,
    ).run()
    state2 = _read_state(root)
    assert (state2.mode, state2.boot_pending, state2.rollback_attempts, state2.last_event, state2.last_errno) == (
        at.MODE_RECOVERY_REQUIRED, 0, 2, at.EVENT_ROLLBACK_FAILED, -errno.EBUSY,
    )
    assert result2.exec_argv == ["bootin.elf", "dmode=1"]
    assert (root / "setting/sen/smode").read_bytes() == b"UU"


def test_pre_linux_reboot_commits_before_restart_and_does_not_loop(tmp_path: Path):
    """Pre-Linux CP/AVCAM ARD_ENTRY_REQUIRES_REBOOT triggers SYS_reboot without FLAG_REBOOT_ON_ROLLBACK,
    strictly after restoring bytes, /usr RO, state=MODE_ROLLED_BACK/boot_pending=0, and WBI drop."""
    root = _init_cam_root(tmp_path)
    orig_dir = tmp_path / "orig"
    mod_dir = tmp_path / "mod"
    orig_dir.mkdir()
    mod_dir.mkdir()

    orig_ap = b"ORIG_AP_" * 300
    orig_cp = b"ORIG_CP_" * 300
    orig_av = b"ORIG_AV_" * 300
    mod_ap = b"MODD_AP_" * 300 + b"TAIL"
    mod_cp = b"MODD_CP_" * 300
    mod_av = b"MODD_AV_" * 300

    (orig_dir / "appFw.so").write_bytes(orig_ap)
    (orig_dir / "cpapp-b.bin").write_bytes(orig_cp)
    (orig_dir / "av-cam.bin").write_bytes(orig_av)
    (mod_dir / "appFw.so").write_bytes(mod_ap)
    (mod_dir / "cpapp-b.bin").write_bytes(mod_cp)
    (mod_dir / "av-cam.bin").write_bytes(mod_av)

    (root / "usr/lib/appFw.so").write_bytes(mod_ap)
    (root / "cp/cpapp-b.bin").write_bytes(mod_cp)
    (root / "system").mkdir(parents=True, exist_ok=True)
    (root / "system/av-cam.bin").write_bytes(mod_av)

    at.pack_ard(
        [
            at.ArdInputSpec("/usr/lib/appFw.so", orig_dir / "appFw.so", mod_dir / "appFw.so", 0),
            at.ArdInputSpec("/cp/cpapp-b.bin", orig_dir / "cpapp-b.bin", mod_dir / "cpapp-b.bin"),
            at.ArdInputSpec("/system/av-cam.bin", orig_dir / "av-cam.bin", mod_dir / "av-cam.bin"),
        ],
        root / "setting/a7c2_guard/rollback/rollback.ard1",
        auto_reboot_pre_linux=True,
    )
    _write_state(
        root,
        at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1, flags=at.FLAG_WBI_DROP),
    )

    res1 = Arm64ShimSandbox(SHIM_ELF, root).run(run_children=False)
    assert res1.outcome == "reboot"
    assert res1.reboot_cmd == 0x01234567
    assert res1.usr_ro_final is True
    assert (root / "usr/lib/appFw.so").read_bytes() == orig_ap
    assert (root / "cp/cpapp-b.bin").read_bytes() == orig_cp
    assert (root / "system/av-cam.bin").read_bytes() == orig_av
    assert (root / "sys/power/image_drop").read_bytes() == b"1\n"
    assert (root / "sys/power/image_mode").read_bytes() == b"0\n"

    st1 = _read_state(root)
    assert (st1.mode, st1.boot_pending, st1.rollback_attempts, st1.last_event, st1.last_errno) == (
        at.MODE_ROLLED_BACK, 0, 0, at.EVENT_ROLLED_BACK, 0,
    )

    # Next cold boot after restart must pass cleanly to bootin.real.elf without looping
    res2 = Arm64ShimSandbox(SHIM_ELF, root).run(run_children=False)
    assert res2.outcome == "execve"
    assert res2.exec_path == "/usr/bin/bootin.real.elf"
    assert res2.flash_writes == []


def test_rescue_force_mode_resets_rollback_attempts_and_is_one_shot(tmp_path: Path):
    root = _init_cam_root(tmp_path)
    _write_state(
        root,
        at.GuardState(mode=at.MODE_RESCUE_FORCE, boot_pending=1, rollback_attempts=2),
    )
    res = Arm64ShimSandbox(SHIM_ELF, root).run(run_children=True)
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert res.exec_argv == ["bootin.elf", "dmode=1"]
    assert len(res.child_runs) == 1
    assert res.child_runs[0].exec_path == "/usr/bin/sen.elf"
    st = _read_state(root)
    assert (st.mode, st.boot_pending, st.rollback_attempts, st.last_event) == (
        at.MODE_DISABLED, 0, 0, at.EVENT_FASTBOOT_RESCUE_TRIGGER,
    )


def test_manual_rescue_once_preserves_pending_flash_rollback_and_normalizes_others(tmp_path: Path):
    # (a) FLASH_DELTA + boot_pending=1: rescue_once enters one-shot fastboot WITHOUT skipping pending rollback
    root_a = _init_cam_root(tmp_path / "pending_flash")
    orig_bytes = b"ORIG_FLASH_TARGET_BYTES_" * 4
    mut_bytes = b"MUTD_FLASH_TARGET_BYTES_" * 4
    orig_file = tmp_path / "orig_target.bin"
    mut_file = root_a / "usr/lib/f1.so"
    orig_file.write_bytes(orig_bytes)
    mut_file.write_bytes(mut_bytes)
    at.pack_ard(
        [at.ArdInputSpec("/usr/lib/f1.so", orig_file, mut_file)],
        root_a / "setting/a7c2_guard/rollback/rollback.ard1",
    )
    (root_a / "setting/a7c2_guard/rescue_once").write_text("RESCUE\n")
    _write_state(
        root_a,
        at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=1, rollback_attempts=1, max_rollback_retry=2),
    )

    res_rescue = Arm64ShimSandbox(SHIM_ELF, root_a).run(run_children=True)
    assert not (root_a / "setting/a7c2_guard/rescue_once").exists()
    assert res_rescue.outcome == "execve"
    assert res_rescue.exec_argv == ["bootin.elf", "dmode=1"]
    assert (root_a / "setting/sen/smode").read_bytes() == b"UU"
    st_after_rescue = _read_state(root_a)
    assert (
        st_after_rescue.mode,
        st_after_rescue.boot_pending,
        st_after_rescue.rollback_attempts,
        st_after_rescue.last_event,
        st_after_rescue.last_errno,
    ) == (at.MODE_FLASH_DELTA, 1, 1, at.EVENT_FASTBOOT_RESCUE_TRIGGER, 0)

    # Next cold boot exits fastboot, cleans smode/sen_armed, AND automatically executes pending apply_ard1!
    res_next = Arm64ShimSandbox(SHIM_ELF, root_a).run(argv=["/usr/bin/bootin.elf"], run_children=False)
    assert res_next.outcome == "execve"
    assert res_next.exec_argv == ["/usr/bin/bootin.elf"]
    assert not (root_a / "setting/sen/smode").exists()
    assert not (root_a / "setting/a7c2_guard/sen_armed").exists()
    assert mut_file.read_bytes() == orig_bytes
    st_restored = _read_state(root_a)
    assert (st_restored.mode, st_restored.boot_pending, st_restored.rollback_attempts, st_restored.last_event) == (
        at.MODE_ROLLED_BACK, 0, 0, at.EVENT_ROLLED_BACK,
    )

    # (b) RESCUE_FORCE + rollback_attempts=2 with rescue_once -> normalizes to MODE_DISABLED, pending=0, attempts=0
    root_b = _init_cam_root(tmp_path / "rescue_force_once")
    (root_b / "setting/a7c2_guard/rescue_once").write_text("RESCUE\n")
    _write_state(
        root_b,
        at.GuardState(mode=at.MODE_RESCUE_FORCE, boot_pending=1, rollback_attempts=2),
    )
    res_b = Arm64ShimSandbox(SHIM_ELF, root_b).run(run_children=True)
    assert res_b.exec_argv == ["bootin.elf", "dmode=1"]
    st_b = _read_state(root_b)
    assert (st_b.mode, st_b.boot_pending, st_b.rollback_attempts, st_b.last_event) == (
        at.MODE_DISABLED, 0, 0, at.EVENT_FASTBOOT_RESCUE_TRIGGER,
    )
    res_b2 = Arm64ShimSandbox(SHIM_ELF, root_b).run(argv=["/usr/bin/bootin.elf"], run_children=False)
    assert res_b2.exec_argv == ["/usr/bin/bootin.elf"]
    assert not (root_b / "setting/sen/smode").exists()


def _early_boot_fixture(tmp_path: Path, *, prelinux: bool = True):
    root = _init_cam_root(tmp_path)
    original = b'firmware-original-' * 128
    patched = original[:33] + b'PATCHED!' + original[41:] + b'-new-tail'
    target = '/cp/cpapp-b.bin' if prelinux else '/usr/lib/appFw.so'
    live = tmp_path / 'live.bin'
    mod = tmp_path / 'patched.bin'
    live.write_bytes(original)
    mod.write_bytes(patched)
    destination = root / target.lstrip('/')
    destination.write_bytes(original)
    flags = at.ARD_ENTRY_REQUIRES_REBOOT if prelinux else 0
    forward = root / 'setting/a7c2_guard/forward.ard1'
    rollback = root / 'setting/a7c2_guard/rollback/rollback.ard1'
    at.pack_ard([at.ArdInputSpec(target, mod, live, flags)], forward)
    at.pack_ard([at.ArdInputSpec(target, live, mod, flags)], rollback)
    _write_state(root, at.GuardState(mode=at.MODE_FLASH_DELTA, boot_pending=0,
                                      flags=at.FLAG_WBI_DROP | (1 << 3), health_delay_sec=1))
    return root, destination, original, patched


def test_early_forward_reboot_then_watchdog(tmp_path: Path):
    root, target, original, patched = _early_boot_fixture(tmp_path)
    _add_healthy_process(root)
    assert target.read_bytes() == original
    first = Arm64ShimSandbox(SHIM_ELF, root).run()
    assert first.outcome == 'reboot'
    assert target.read_bytes() == patched
    assert not (root / 'setting/a7c2_guard/forward.ard1').exists()
    staged = _read_state(root)
    assert (staged.mode, staged.boot_pending, staged.flags & (1 << 3)) == (at.MODE_FLASH_DELTA, 0, 0)
    assert staged.last_event == at.EVENT_ARMED_FLASH
    second = Arm64ShimSandbox(SHIM_ELF, root).run(run_children=True)
    assert second.outcome == 'execve'
    healthy = _read_state(root)
    assert (healthy.mode, healthy.boot_pending, healthy.last_event) == (at.MODE_FLASH_DELTA, 0, at.EVENT_HEALTH_OK)


def test_early_forward_corruption_immediately_rolls_back(tmp_path: Path):
    root, target, original, _ = _early_boot_fixture(tmp_path)
    forward = root / 'setting/a7c2_guard/forward.ard1'
    bad = bytearray(forward.read_bytes())
    bad[-1] ^= 1
    forward.write_bytes(bad)
    res = Arm64ShimSandbox(SHIM_ELF, root).run()
    assert res.outcome == 'execve'
    assert target.read_bytes() == original
    assert not forward.exists()
    state = _read_state(root)
    assert (state.mode, state.boot_pending, state.last_event) == (at.MODE_ROLLED_BACK, 0, at.EVENT_ROLLED_BACK)
    assert state.last_errno < 0


def test_rescue_cancels_not_yet_started_forward(tmp_path: Path):
    root, target, original, _ = _early_boot_fixture(tmp_path)
    (root / 'setting/a7c2_guard/rescue_once').write_bytes(b'1')
    res = Arm64ShimSandbox(SHIM_ELF, root).run()
    assert res.exec_argv == ['bootin.elf', 'dmode=1']
    assert target.read_bytes() == original
    state = _read_state(root)
    assert (state.mode, state.boot_pending, state.flags & (1 << 3)) == (at.MODE_DISABLED, 0, 0)


def test_early_forward_refuses_target_writes_when_latch_fails(tmp_path: Path):
    root, target, original, _ = _early_boot_fixture(tmp_path)
    res = Arm64ShimSandbox(SHIM_ELF, root, fail_state_rename=True).run()
    assert res.outcome == 'execve'
    assert target.read_bytes() == original
    assert not any(p.startswith(('/usr/', '/cp/', '/system/')) for p in res.flash_writes)
    state = _read_state(root)
    assert state.boot_pending == 0 and state.flags & at.FLAG_PENDING_FORWARD


def test_interrupted_forward_rolls_back_next_boot(tmp_path: Path):
    root, target, original, patched = _early_boot_fixture(tmp_path)
    interrupted = Arm64ShimSandbox(SHIM_ELF, root, fail_after_target_pwrite=1).run()
    assert interrupted.outcome == 'power_cut'
    state = _read_state(root)
    assert state.boot_pending == 1 and not state.flags & at.FLAG_PENDING_FORWARD
    assert target.read_bytes() != original
    recovered = Arm64ShimSandbox(SHIM_ELF, root).run()
    assert recovered.outcome == 'reboot'
    assert target.read_bytes() == original and target.read_bytes() != patched
    state = _read_state(root)
    assert (state.mode, state.boot_pending, state.last_event) == (at.MODE_ROLLED_BACK, 0, at.EVENT_ROLLED_BACK)


def test_watchdog_verifies_im_elf_and_auto_rolls_back_when_absent(tmp_path: Path):
    # (a) /usr/bin/im.elf staged on disk, no healthy im.elf in /proc -> auto-applies rollback & reboots
    root_bad, target_bad, orig_bad, _ = _early_boot_fixture(tmp_path / "hung", prelinux=False)
    (root_bad / "usr/bin/im.elf").write_bytes(b"ELF")
    (root_bad / "proc/100").mkdir(parents=True, exist_ok=True)
    (root_bad / "proc/100/comm").write_text("bootin.real.elf\n")
    (root_bad / "proc/100/status").write_text("Name:\tbootin.real.elf\nState:\tS (sleeping)\n")
    (root_bad / "proc/100/maps").write_text("")
    _write_state(
        root_bad,
        at.GuardState(
            mode=at.MODE_FLASH_DELTA,
            boot_pending=0,
            flags=at.FLAG_WBI_DROP | at.FLAG_REBOOT_ON_ROLLBACK,
            health_delay_sec=1,
        ),
    )
    res_bad = Arm64ShimSandbox(SHIM_ELF, root_bad).run(run_children=True)
    assert res_bad.outcome == "execve"
    assert len(res_bad.child_runs) == 1
    assert res_bad.child_runs[0].outcome == "reboot"
    assert target_bad.read_bytes() == orig_bad
    st_bad = _read_state(root_bad)
    assert (st_bad.mode, st_bad.boot_pending, st_bad.last_event) == (at.MODE_ROLLED_BACK, 0, at.EVENT_ROLLED_BACK)
    assert st_bad.last_errno == -110

    # (b) /usr/bin/im.elf staged on disk + healthy im.elf mapping /usr/lib/appFw.so -> EVENT_HEALTH_OK
    root_ok, target_ok, _, patched_ok = _early_boot_fixture(tmp_path / "healthy", prelinux=False)
    target_ok.write_bytes(patched_ok)
    (root_ok / "usr/bin/im.elf").write_bytes(b"ELF")
    (root_ok / "proc/505").mkdir(parents=True, exist_ok=True)
    (root_ok / "proc/505/exe").hardlink_to(root_ok / "usr/bin/im.elf")
    (root_ok / "proc/505/comm").write_text("im.elf\n")
    (root_ok / "proc/505/status").write_text("Name:\tim.elf\nState:\tS (sleeping)\n")
    (root_ok / "proc/505/maps").write_text("7f80000000-7f81000000 r-xp 00000000 b3:07 123 /usr/lib/appFw.so\n")
    _write_state(
        root_ok,
        at.GuardState(
            mode=at.MODE_FLASH_DELTA,
            boot_pending=0,
            flags=at.FLAG_WBI_DROP,
            health_delay_sec=1,
        ),
    )
    res_ok = Arm64ShimSandbox(SHIM_ELF, root_ok).run(run_children=True)
    assert res_ok.outcome == "execve"
    assert len(res_ok.child_runs) == 1
    assert res_ok.child_runs[0].outcome == "exit"
    assert target_ok.read_bytes() == patched_ok
    st_ok = _read_state(root_ok)
    assert (st_ok.mode, st_ok.boot_pending, st_ok.last_event, st_ok.last_errno) == (
        at.MODE_FLASH_DELTA,
        0,
        at.EVENT_HEALTH_OK,
        0,
    )

    # (c) Real A7C2 behavior: im.elf links libosal_utm.so which renames comm via prctl(PR_SET_NAME),
    #     and /proc/<pid>/maps has /usr/lib/appFw.so crossing a 512B read boundary -> still EVENT_HEALTH_OK!
    root_renamed, target_ren, _, patched_ren = _early_boot_fixture(tmp_path / "renamed", prelinux=False)
    target_ren.write_bytes(patched_ren)
    (root_renamed / "usr/bin/im.elf").write_bytes(b"ELF")
    (root_renamed / "proc/519").mkdir(parents=True, exist_ok=True)
    (root_renamed / "proc/519/exe").hardlink_to(root_renamed / "usr/bin/im.elf")
    (root_renamed / "proc/519/comm").write_text("OsalMainTask\n")
    (root_renamed / "proc/519/status").write_text("Name:\tOsalMainTask\nState:\tS (sleeping)\n")
    (root_renamed / "proc/519/maps").write_text(("a" * 504) + " /usr/lib/appFw.so\n")
    _write_state(
        root_renamed,
        at.GuardState(
            mode=at.MODE_FLASH_DELTA,
            boot_pending=0,
            flags=at.FLAG_WBI_DROP,
            health_delay_sec=1,
        ),
    )
    res_ren = Arm64ShimSandbox(SHIM_ELF, root_renamed).run(run_children=True)
    assert res_ren.outcome == "execve"
    assert len(res_ren.child_runs) == 1
    assert res_ren.child_runs[0].outcome == "exit"
    assert target_ren.read_bytes() == patched_ren
    st_ren = _read_state(root_renamed)
    assert (st_ren.mode, st_ren.boot_pending, st_ren.last_event, st_ren.last_errno) == (
        at.MODE_FLASH_DELTA,
        0,
        at.EVENT_HEALTH_OK,
        0,
    )


@pytest.mark.parametrize("replace_pid", [False, True], ids=["exited", "restarted"])
def test_watchdog_requires_two_consecutive_healthy_polls(tmp_path: Path, replace_pid: bool):
    """A single sample per PID cannot confirm startup."""
    root, target, orig_bytes, _ = _early_boot_fixture(tmp_path, prelinux=False)
    (root / "usr/bin/im.elf").write_bytes(b"ELF")
    (root / "proc/505").mkdir(parents=True, exist_ok=True)
    (root / "proc/505/exe").hardlink_to(root / "usr/bin/im.elf")
    (root / "proc/505/status").write_text("Name:\tOsalMainTask\nState:\tS (sleeping)\n")
    (root / "proc/505/maps").write_text("7f80000000-7f81000000 r-xp 00000000 b3:07 123 /usr/lib/appFw.so\n")
    _write_state(
        root,
        at.GuardState(
            mode=at.MODE_FLASH_DELTA,
            boot_pending=0,
            flags=at.FLAG_WBI_DROP | at.FLAG_REBOOT_ON_ROLLBACK,
            health_delay_sec=25,
        ),
    )

    class TransientProcSandbox(Arm64ShimSandbox):
        def _handle_intr(self, uc, intno, user_data):
            before = len(self.nanosleeps)
            super()._handle_intr(uc, intno, user_data)
            if before == 1 and len(self.nanosleeps) == 2:
                proc = self.root_dir / "proc"
                if replace_pid:
                    (proc / "505").rename(proc / "506")
                else:
                    (proc / "505/maps").unlink()
            if replace_pid and before == 2 and len(self.nanosleeps) == 3:
                (self.root_dir / "proc/506/maps").unlink()

    res = TransientProcSandbox(SHIM_ELF, root).run(run_children=True)
    assert res.outcome == "execve"
    assert len(res.child_runs) == 1
    assert res.child_runs[0].outcome == "reboot"
    assert len(res.child_runs[0].nanosleeps) == 40
    assert res.child_runs[0].nanosleeps[0] == 5
    assert target.read_bytes() == orig_bytes
    st = _read_state(root)
    assert (st.mode, st.boot_pending, st.last_event) == (at.MODE_ROLLED_BACK, 0, at.EVENT_ROLLED_BACK)
