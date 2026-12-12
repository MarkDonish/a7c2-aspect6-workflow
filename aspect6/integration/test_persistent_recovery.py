"""Cold-boot v2 transaction & recovery on one private, file-backed Sony 4.9.337-scel+ QEMU disk.

The Sony kernel has loop and FUSE but no virtio-blk. Each independent VM maps
the same file as a separate QEMU memory bank. Its loop devices expose ext2
(/usr) and VFAT (/cp, /system and /setting). Only the first boot receives the
full source tree. Every scenario begins from the clean 73-file stock baseline
with TX_QUEUED and executes real early-boot forward apply via aspect_tx_shim.elf.
No host device, host filesystem share, or network is used.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from unittest.mock import patch

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "guard/tools"))
sys.path.insert(0, str(HERE))

import ard_tool as at  # noqa: E402
import aspect_transaction as tx  # noqa: E402
import build_aspect6_all as b6  # noqa: E402
import build_aspect_tx_shim  # noqa: E402
import run_sony_kernel_qemu as rk  # noqa: E402

MIB = 1024**2
DISK_BYTES = 1024 * MIB
LINUX_EIO = 5
LINUX_EILSEQ = 84
LINUX_ETIMEDOUT = 110
MOCK_LOADER = b'#!/bin/busybox sh\necho "FIXTURE_REAL_BOOTIN args=$*"\n'
MOCK_SEN = b"#!/bin/busybox sh\necho FIXTURE_SEN_FASTBOOT\n"
STATE = "/setting/a7c2_guard/state"
FORWARD = "/setting/a7c2_guard/forward.ard1"
REVERSE = "/setting/a7c2_guard/rollback/rollback.ard1"
SEN_SMODE = "/setting/sen/smode"


@pytest.fixture(scope="module")
def guest_assets(tmp_path_factory):
    td = tmp_path_factory.mktemp("persistent-guest-v2")
    tools = []
    for source, target in (
        (HERE / "guest_fixture_disk.c", "fixture_disk"),
        (ROOT / "aspect6/applier/tests/guest_sha256sum.c", "fixture_sha"),
    ):
        binary = td / target
        subprocess.run(
            [sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-musl",
             "-static", "-Os", "-Wall", "-Wextra", "-Werror", "-I", str(ROOT / "guard/src"),
             str(source), "-o", str(binary)],
            check=True,
        )
        tools.append((f"sbin/{target}", binary.read_bytes(), 0o755))

    fwd_path = b6.OUT_DIR / "forward_aspect6_offline_v2.ard1"
    rev_path = b6.OUT_DIR / "rollback_aspect6_offline_v2.ard1"
    shim_elf = td / "aspect_tx_shim_test.elf"
    build_meta = build_aspect_tx_shim.build(
        forward_ard=fwd_path,
        rollback_ard=rev_path,
        out_elf=shim_elf,
        manifest_json=None,
        extra_cflags=["-DA6_TX_WATCHDOG_INIT_DELAY=1u", "-DA6_TX_WATCHDOG_POLLS=3u"],
    )
    desc = tx.describe(fwd_path.read_bytes(), rev_path.read_bytes())
    assert build_meta["tx_generation"] == desc["generation"]
    return {
        "tools": tools,
        "shim_bytes": shim_elf.read_bytes(),
        "forward_bytes": fwd_path.read_bytes(),
        "reverse_bytes": rev_path.read_bytes(),
        "desc": desc,
    }


def _boot(disk: Path, identity: tuple[int, int], init: str, extras, log: Path):
    run = rk.run_qemu_process

    def attach(cmd, **kwargs):
        st = disk.lstat()
        assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == DISK_BYTES
        assert (st.st_dev, st.st_ino) == identity
        assert cmd[cmd.index("-nic") + 1] == "none" and "-nodefaults" in cmd
        insert = cmd.index("-m") + 2
        assert cmd[insert - 1] == "24576"
        path = os.fspath(disk).replace(",", ",,")
        args = [
            "-object", "memory-backend-ram,id=volatile,size=23552M",
            "-object", f"memory-backend-file,id=fixture,size=1024M,share=on,mem-path={path}",
            "-numa", "node,nodeid=0,memdev=volatile,cpus=0",
            "-numa", "node,nodeid=1,memdev=fixture",
        ]
        return run(cmd[:insert] + args + cmd[insert:], **kwargs)

    with patch.object(rk, "run_qemu_process", attach):
        res = rk.boot_sony_kernel(
            init, extra_files=extras, include_shim=False, timeout_sec=300,
            stop_on_restart_banner=True,
        )
    log.write_text(res.log, encoding="utf-8")
    log.with_suffix(".json").write_text(json.dumps({
        "returncode": res.returncode,
        "timed_out": res.timed_out,
        "restart_banner": res.saw_restarting_system,
        "poweroff_banner": res.saw_power_down,
        "stop_on_restart_banner": True,
    }) + "\n", encoding="utf-8")
    if res.saw_restarting_system:
        assert res.returncode in (0, -signal.SIGTERM, -signal.SIGKILL), res.log[-3000:]
    if res.saw_power_down:
        assert res.returncode == 0, res.log[-3000:]
    assert not res.timed_out and "FIXTURE_KERNEL=4.9.337-scel+" in res.log, res.log[-3000:]
    assert "Kernel panic" not in res.log and "FIXTURE_FAILED" not in res.log, res.log[-3000:]
    return res


def _mounts(*, first: bool = False) -> str:
    setup = ""
    if first:
        setup = "for i in 1 2 3; do /sbin/mkdosfs /dev/fixture$i; done"
    return f"""#!/bin/busybox sh
set -eu
trap 'echo FIXTURE_FAILED; poweroff -f' EXIT
mount -t proc proc /proc
mount -t sysfs sysfs /sys
echo "FIXTURE_KERNEL=$(/bin/busybox uname -r)"
/sbin/fixture_disk
{setup}
mount -t ext2 -o {'rw' if first else 'ro'},noatime /dev/fixture0 /usr
mount -t vfat -o rw,noatime /dev/fixture1 /cp
mount -t vfat -o rw,noatime /dev/fixture2 /system
mount -t vfat -o rw,noatime /dev/fixture3 /setting
"""


def _checks(tag: str, targets: list[str]) -> str:
    return (
        f"for p in {shlex.join(targets)}; do\n"
        '  fact=$(/sbin/fixture_sha "$p")\n'
        f'  echo "{tag} $fact"\n'
        "done\n"
    )


def _verify(log: str, tag: str, expected: dict[str, str]) -> None:
    pairs = re.findall(rf"^{tag} ([0-9a-f]{{64}}) +([^\s]+)\s*$", log, re.MULTILINE)
    assert len(pairs) == len(expected) == 73
    assert {name: digest for digest, name in pairs} == expected


@pytest.mark.parametrize(
    "scenario",
    [
        "real_forward_missing_im",
        "real_forward_staged_rollback",
        "real_forward_corrupt_state_p0_06",
        "real_forward_rollback_fail_hold_p0_05",
    ],
)
def test_persistent_v2_73_file_recovery(tmp_path: Path, guest_assets: dict, scenario: str):
    records = json.loads(b6.MASTER_MANIFEST.read_text(encoding="utf-8"))["files"]
    targets = [r["target"] for r in records]
    assert len(set(targets)) == len(targets) == 73
    for t in targets:
        at.validate_target_path(t)

    forward = guest_assets["forward_bytes"]
    reverse = guest_assets["reverse_bytes"]
    gen = guest_assets["desc"]["generation"]
    guest_tools = list(guest_assets["tools"])

    cookie = os.urandom(16)
    guest_tools = [*guest_tools, ("extra/fixture-id", cookie, 0o400)]
    entries = list(guest_tools)
    baseline, patched = {}, {}
    for rec in records:
        t, name = rec["target"], Path(rec["target"]).name
        src = b6.LIVE_DIR / "uxc" / name if rec["layer"] == "resources_string" else b6.LIVE_DIR / name
        data = src.read_bytes()
        baseline[t] = hashlib.sha256(data).hexdigest()
        patched[t] = b6.sha256_path(b6.FS_DIR / t.lstrip("/"))
        assert (baseline[t], patched[t]) == (rec["live_sha256"], rec["patched_sha256"])
        entries.append((f"seed{t}", data, 0o600))

    assert {f["target_path"]: f["orig_sha256"].hex() for f in at.parse_ard(reverse)["files"]} == baseline
    assert {f["target_path"]: f["orig_sha256"].hex() for f in at.parse_ard(forward)["files"]} == patched

    with tempfile.TemporaryDirectory(dir=tmp_path, prefix="disk-") as private:
        disk = Path(private) / "fixture.raw"
        with disk.open("xb") as out, (rk.PART_DIR / "nflasha15").open("rb") as src:
            assert os.fstat(src.fileno()).st_size < 768 * MIB
            shutil.copyfileobj(src, out, length=MIB)
            out.seek(DISK_BYTES - len(cookie))
            out.write(cookie)
        st = disk.lstat()
        identity = (st.st_dev, st.st_ino)

        state_queued = tx.state_bytes(gen, tx.QUEUED)
        state_ready = tx.state_bytes(gen, tx.READY)
        entries.extend([
            ("extra/shim", guest_assets["shim_bytes"], 0o755),
            ("extra/real", MOCK_LOADER, 0o755),
            ("extra/sen", MOCK_SEN, 0o755),
            ("extra/reverse", reverse, 0o600),
            ("extra/forward", forward, 0o600),
            ("extra/queued", state_queued, 0o600),
        ])

        # Boot 1: Seed clean 73-file baseline & execute REAL early-boot forward apply via aspect_tx_shim.elf.
        init1 = _mounts(first=True) + f"""
mkdir -p /setting/a7c2_guard/rollback /usr/bin /usr/lib /usr/share/app
for p in {shlex.join(targets)}; do cp "/seed$p" "$p"; done
cp /extra/shim /usr/bin/bootin.elf
cp /extra/real /usr/bin/bootin.real.elf
cp /extra/sen /usr/bin/sen.elf
chmod 0555 /usr/bin/bootin.elf /usr/bin/bootin.real.elf /usr/bin/sen.elf
cp /extra/reverse {REVERSE}
cp /extra/forward {FORWARD}
cp /extra/queued {STATE}
mount -o remount,ro /usr
sync
{_checks("BEFORE", targets)}
echo FORWARD_VIA_ASPECT_TX_V2
/usr/bin/bootin.elf
exit 1
"""
        boot1 = _boot(disk, identity, init1, entries, tmp_path / "01-forward.log")
        assert boot1.saw_restarting_system and not boot1.saw_power_down
        assert "FIXTURE_REAL_BOOTIN" not in boot1.log
        assert "FORWARD_VIA_ASPECT_TX_V2" in boot1.log
        _verify(boot1.log, "BEFORE", baseline)
        del entries

        # Boot 2: Verify TX_READY + all 73 files patched on disk, then execute scenario fault.
        boot2_header = _mounts() + f"""
test ! -e {FORWARD}
cmp {STATE} /extra/tx-ready
{_checks("AFTER_FORWARD", targets)}
"""
        common2 = list(guest_tools) + [("extra/tx-ready", state_ready, 0o600)]

        if scenario == "real_forward_missing_im":
            init2 = boot2_header + "/usr/bin/bootin.elf\necho FIXTURE_WAIT_WATCHDOG\nsleep 200\nexit 1\n"
            boot2 = _boot(disk, identity, init2, common2, tmp_path / "02-active.log")
            _verify(boot2.log, "AFTER_FORWARD", patched)
            assert boot2.saw_restarting_system and "FIXTURE_WAIT_WATCHDOG" in boot2.log

            rolled = tx.state_bytes(gen, tx.ROLLED_BACK, error=-LINUX_ETIMEDOUT)
            boot3 = _boot(
                disk,
                identity,
                _mounts() + f"""{_checks("COLD_IN", targets)}
cmp {STATE} /extra/rolled-back
/usr/bin/bootin.elf
cmp {STATE} /extra/rolled-back
test ! -e {FORWARD}
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
{_checks("RECOVERED", targets)}
echo FIXTURE_RECOVERED
poweroff -f
""",
                [*guest_tools, ("extra/rolled-back", rolled, 0o600)],
                tmp_path / "03-recovered.log",
            )
            assert boot3.returncode == 0 and boot3.saw_power_down and not boot3.saw_restarting_system
            assert "FIXTURE_RECOVERED" in boot3.log and "FIXTURE_REAL_BOOTIN args=" in boot3.log
            _verify(boot3.log, "COLD_IN", baseline)
            _verify(boot3.log, "RECOVERED", baseline)

        elif scenario == "real_forward_staged_rollback":
            staged = tx.state_bytes(gen, tx.RECOVERING, attempts=0)
            boot2 = _boot(
                disk,
                identity,
                boot2_header + f"cp /extra/staged {STATE}\nsync\necho STAGED_BOUNDARY\npoweroff -f\n",
                [*common2, ("extra/staged", staged, 0o600)],
                tmp_path / "02-staged.log",
            )
            _verify(boot2.log, "AFTER_FORWARD", patched)
            assert boot2.saw_power_down and not boot2.saw_restarting_system and "STAGED_BOUNDARY" in boot2.log

            boot3 = _boot(
                disk,
                identity,
                _mounts() + f"{_checks('COLD_IN', targets)}\n/usr/bin/bootin.elf\nexit 1\n",
                guest_tools,
                tmp_path / "03-rollback.log",
            )
            _verify(boot3.log, "COLD_IN", patched)
            assert boot3.saw_restarting_system and "FIXTURE_REAL_BOOTIN" not in boot3.log

            rolled = tx.state_bytes(gen, tx.ROLLED_BACK, error=-LINUX_EIO)
            boot4 = _boot(
                disk,
                identity,
                _mounts() + f"""{_checks("COLD_IN_FINAL", targets)}
cmp {STATE} /extra/rolled-back
/usr/bin/bootin.elf
cmp {STATE} /extra/rolled-back
test ! -e {FORWARD}
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
{_checks("RECOVERED", targets)}
echo FIXTURE_RECOVERED
poweroff -f
""",
                [*guest_tools, ("extra/rolled-back", rolled, 0o600)],
                tmp_path / "04-recovered.log",
            )
            assert boot4.returncode == 0 and boot4.saw_power_down and "FIXTURE_REAL_BOOTIN args=" in boot4.log
            assert "FIXTURE_RECOVERED" in boot4.log
            _verify(boot4.log, "COLD_IN_FINAL", baseline)
            _verify(boot4.log, "RECOVERED", baseline)

        elif scenario == "real_forward_corrupt_state_p0_06":
            corrupt = bytearray(state_ready)
            corrupt[-1] ^= 0xFF
            boot2 = _boot(
                disk,
                identity,
                boot2_header + f"cp /extra/corrupt {STATE}\nsync\n/usr/bin/bootin.elf\nexit 1\n",
                [*common2, ("extra/corrupt", bytes(corrupt), 0o600)],
                tmp_path / "02-corrupt-state.log",
            )
            _verify(boot2.log, "AFTER_FORWARD", patched)
            assert boot2.saw_restarting_system and "FIXTURE_REAL_BOOTIN" not in boot2.log

            rolled = tx.state_bytes(gen, tx.ROLLED_BACK, error=-LINUX_EILSEQ)
            boot3 = _boot(
                disk,
                identity,
                _mounts() + f"""{_checks("COLD_IN", targets)}
cmp {STATE} /extra/rolled-back
/usr/bin/bootin.elf
cmp {STATE} /extra/rolled-back
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
{_checks("RECOVERED", targets)}
echo FIXTURE_RECOVERED_P0_06
poweroff -f
""",
                [*guest_tools, ("extra/rolled-back", rolled, 0o600)],
                tmp_path / "03-recovered.log",
            )
            assert boot3.returncode == 0 and boot3.saw_power_down and "FIXTURE_RECOVERED_P0_06" in boot3.log
            assert "FIXTURE_REAL_BOOTIN args=" in boot3.log
            _verify(boot3.log, "COLD_IN", baseline)
            _verify(boot3.log, "RECOVERED", baseline)

        else:
            # real_forward_rollback_fail_hold_p0_05:
            # Corrupt rollback.ard1, trigger attempt 1 -> reboot; attempt 2 -> TX_HOLD + software fastboot;
            # subsequent cold boot must remain in TX_HOLD + software fastboot.
            bad_rev = bytearray(reverse)
            bad_rev[-5] ^= 0xFF
            staged0 = tx.state_bytes(gen, tx.RECOVERING, attempts=0)
            boot2 = _boot(
                disk,
                identity,
                boot2_header + f"""cp /extra/bad-reverse {REVERSE}
cp /extra/staged0 {STATE}
sync
/usr/bin/bootin.elf
exit 1
""",
                [*common2, ("extra/bad-reverse", bytes(bad_rev), 0o600), ("extra/staged0", staged0, 0o600)],
                tmp_path / "02-rb-fail-att1.log",
            )
            _verify(boot2.log, "AFTER_FORWARD", patched)
            assert boot2.saw_restarting_system and "FIXTURE_REAL_BOOTIN" not in boot2.log

            rec_att1 = tx.state_bytes(gen, tx.RECOVERING, attempts=1, error=-LINUX_EILSEQ)
            hold_state = tx.state_bytes(gen, tx.HOLD, attempts=2, error=-LINUX_EILSEQ)
            boot3 = _boot(
                disk,
                identity,
                _mounts() + f"""cmp {STATE} /extra/rec-att1
/usr/bin/bootin.elf
sleep 1
cmp {STATE} /extra/hold
cmp {SEN_SMODE} /extra/uu
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
echo FIXTURE_ENTERED_HOLD
poweroff -f
""",
                [
                    *guest_tools,
                    ("extra/rec-att1", rec_att1, 0o600),
                    ("extra/hold", hold_state, 0o600),
                    ("extra/uu", b"UU", 0o600),
                ],
                tmp_path / "03-rb-fail-hold.log",
            )
            assert boot3.returncode == 0 and boot3.saw_power_down and not boot3.saw_restarting_system
            assert "FIXTURE_ENTERED_HOLD" in boot3.log
            assert "FIXTURE_SEN_FASTBOOT" in boot3.log
            assert "FIXTURE_REAL_BOOTIN args=dmode=1" in boot3.log
            assert "FIXTURE_REAL_BOOTIN args=\n" not in boot3.log

            boot4 = _boot(
                disk,
                identity,
                _mounts() + f"""cmp {STATE} /extra/hold
/usr/bin/bootin.elf
sleep 1
cmp {STATE} /extra/hold
cmp {SEN_SMODE} /extra/uu
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
echo FIXTURE_HOLD_PERSISTED
poweroff -f
""",
                [*guest_tools, ("extra/hold", hold_state, 0o600), ("extra/uu", b"UU", 0o600)],
                tmp_path / "04-hold-persist.log",
            )
            assert boot4.returncode == 0 and boot4.saw_power_down and not boot4.saw_restarting_system
            assert "FIXTURE_HOLD_PERSISTED" in boot4.log
            assert "FIXTURE_SEN_FASTBOOT" in boot4.log
            assert "FIXTURE_REAL_BOOTIN args=dmode=1" in boot4.log
            assert "FIXTURE_REAL_BOOTIN args=\n" not in boot4.log
