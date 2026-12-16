"""Offline v2 worker ABI checks and a persistent Sony-kernel stock 2.01 lifecycle."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shlex
import shutil
import sys
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from aspect6.applier.tests import test_applier_offline_and_qemu as guest  # noqa: E402
from aspect6.integration import test_stock201_e2e_qemu as stock  # noqa: E402

ac, mc = guest.ac, guest.mc
recovery, tx = stock.recovery, stock.tx
STATE, FORWARD, REVERSE = recovery.STATE, recovery.FORWARD, recovery.REVERSE


def test_v2_wire_formats():
    state = tx.state_bytes("ab" * 32, tx.QUEUED)
    common = dict(nonce=b"test-v2-codec-01", expected_stock_bootin_sha256=b"S" * 32,
                  expected_shim_sha256=b"H" * 32, ard_size=123, ard_sha256=b"A" * 32)
    m3 = mc.pack_m3_request_v2(op=mc.M3_OP_STATUS_VERIFY, state_payload=state,
                               drill_mut_size=456, **common)
    a6 = ac.pack_a6_request_v2(op=ac.A6_OP_PRECHECK, armed_state_payload=state,
                              afd_size=456, afd_sha256=b"F" * 32, **common)
    for raw, magic, length, unpack, legacy, field in (
        (m3, b"A7M3Q002", 280, mc.unpack_m3_request_v2, mc.unpack_m3_request, "state_payload"),
        (a6, b"A7A6Q002", 244, ac.unpack_a6_request_v2, ac.unpack_a6_request, "armed_state_payload"),
    ):
        assert len(raw) == length and raw[:8] == magic
        parsed = unpack(raw)
        assert parsed["version"] == 2 and parsed[field] == state
        assert parsed["nonce"] == common["nonce"] and parsed["ard_size"] == 123
        assert parsed.get("afd_size", parsed.get("drill_mut_size")) == 456
        for bad in (raw[:-1], raw + b"x", raw[:-1] + bytes([raw[-1] ^ 1])):
            with pytest.raises(ValueError):
                unpack(bad)
        with pytest.raises(ValueError):
            legacy(raw)


def _nonce(tag):
    return tag.encode("ascii").ljust(16, b"_")


def _requests(gen, bootin, shim, forward, reverse):
    hashes = dict(expected_stock_bootin_sha256=hashlib.sha256(bootin).digest(),
                  expected_shim_sha256=hashlib.sha256(shim).digest())
    requests = {}
    for tag, op in (("INSTALL", mc.M3_OP_INSTALL_GUARD), ("STATUS", mc.M3_OP_STATUS_VERIFY),
                    ("UNINSTALL", mc.M3_OP_UNINSTALL_GUARD), ("DRILL", mc.M3_OP_ARM_HARMLESS_DRILL)):
        write = op in (mc.M3_OP_INSTALL_GUARD, mc.M3_OP_UNINSTALL_GUARD)
        requests[tag] = mc.pack_m3_request_v2(
            nonce=_nonce(tag), op=op, flags=mc.M3_REQ_FLAG_WBI_DROP if write else 0,
            state_payload=tx.state_bytes(gen, tx.ROLLED_BACK) if tag == "INSTALL" else bytes(68), **hashes)
    for tag, op in (("PRE", ac.A6_OP_PRECHECK), ("QUEUE", ac.A6_OP_STAGE_EARLY_BOOT),
                    ("REVERT", ac.A6_OP_STAGE_ROLLBACK), ("WRONG_GEN", ac.A6_OP_PRECHECK),
                    ("RESUME", ac.A6_OP_PRECHECK), ("WRONG_PAIR", ac.A6_OP_PRECHECK),
                    ("NO_WBI", ac.A6_OP_STAGE_EARLY_BOOT)):
        rb = op == ac.A6_OP_STAGE_ROLLBACK
        pin = "aa" * 32 if tag in ("WRONG_GEN", "WRONG_PAIR") else gen
        flags = ac.A6_REQ_FLAG_WBI_DROP if tag in ("QUEUE", "REVERT") else 0
        if tag == "RESUME":
            flags = ac.A6_REQ_FLAG_ALLOW_ALREADY_APPLIED
        requests[tag] = ac.pack_a6_request_v2(
            nonce=_nonce(tag), op=op, flags=flags,
            armed_state_payload=tx.state_bytes(pin, tx.RECOVERING if rb else tx.QUEUED),
            ard_size=len(reverse), ard_sha256=hashlib.sha256(reverse).digest(),
            afd_size=0 if rb else len(forward), afd_sha256=bytes(32) if rb else hashlib.sha256(forward).digest(),
            **hashes)
    return requests


@pytest.fixture(scope="module")
def stock_build(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("v2-stock")
    out = tmp / "universal"
    summary = stock.universal.run_universal_build(stock.STOCK, out, profile="stock_201")
    manifest, fw, rb, shim = stock._check_build(out, summary, "stock_201")
    seeds, before, after = stock._seed_stock(out / "bundle", manifest, fw, rb)
    bootin = (stock.STOCK / "bootin.elf").read_bytes()
    gen = summary["tx_generation"]
    requests = _requests(gen, bootin, shim, fw, rb)
    states = {name: tx.state_bytes(gen, phase) for phase, name in tx.PHASES.items()}
    states["restored"] = tx.state_bytes(gen, tx.ROLLED_BACK, error=-recovery.LINUX_EIO)
    entries = [("extra/" + name, data, 0o600) for name, data in {
        "bootin": bootin, "shim": shim, "forward": fw, "reverse": rb, **states, **requests,
    }.items()]
    for name, builder, key, harness in (
        ("m3", guest.bm3, "m3_guard_worker_so", guest.bm3.compile_m3_dlopen_harness_bytes),
        ("a6", guest.baw, "aspect6_apply_worker_so", guest.baw.compile_a6_dlopen_harness_bytes),
    ):
        meta = builder.build()[key]
        data = builder.OUT_SO.read_bytes()
        assert hashlib.sha256(data).hexdigest() == meta["sha256"]
        assert len(data) <= 32768 and not (meta["dt_needed"] or meta["undef_syms"] or meta["rela_count"])
        entries.extend([(f"extra/{name}", data, 0o755), (f"sbin/{name}", harness()[0], 0o755)])
    return entries, seeds, before, after, gen


# These nodes stand in for the camera's WBI controls in the isolated guest.
WORKER_SETUP = """
mkdir -p /tmp/jiritsu /sys/power
mount -t tmpfs tmpfs /sys/power
printf 0 > /sys/power/image_drop
printf 2 > /sys/power/image_mode
m3() {
    cp "/extra/$1" /tmp/jiritsu/a7c2_m3.req
    cp /extra/m3 /tmp/jiritsu/libJit.so
    /sbin/m3 "$1"
}
a6() {
    cp "/extra/$1" /tmp/jiritsu/a7c2_a6.req
    cp /extra/reverse /tmp/jiritsu/a7c2_a6.ard
    if [ "$1" != REVERT ]; then cp /extra/forward /tmp/jiritsu/a7c2_a6.fard; fi
    cp /extra/a6 /tmp/jiritsu/libJit.so
    /sbin/a6 "$1"
}
"""
USR_RO = "grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'"
# Use the real stock ELF. Its dynamic loader reports the exec path and exits
# before the stock application would need any physical camera peripherals.
PASSTHROUGH = """
LD_SHOW_AUXV=1 LD_TRACE_LOADED_OBJECTS=1 /usr/bin/bootin.elf > /tmp/trace
cat /tmp/trace
grep -q 'libbackup.so' /tmp/trace
grep -q 'AT_EXECFN.*bootin.real.elf' /tmp/trace
"""
INSTALLED = f"""
cmp /extra/shim /usr/bin/bootin.elf
cmp /extra/bootin /usr/bin/bootin.real.elf
{USR_RO}
"""
TARGETS_RO = """
mount -o remount,ro /cp
mount -o remount,ro /system
grep ' /cp ' /proc/mounts | grep -q ' ro[, ]'
grep ' /system ' /proc/mounts | grep -q ' ro[, ]'
"""


def _result(log, tag, *, a6=False, rc=0):
    parse = guest._extract_a6_res if a6 else guest._extract_m3_res
    result = parse(log, tag, _nonce(tag))
    assert result["version"] == 2 and result["unlink_rc"] == 0
    assert result["child_pid"] > 0 and result["child_pid"] != result["parent_pid"]
    assert result["status_rc"] == rc, result
    if rc == 0:
        assert result["step_failed"] == 0
    if a6:
        assert result["files_applied"] == 0
        if not rc:
            assert result["files_verified"] == result["files_total"] == 73
            flags = (ac.A6_RES_FLAG_USR_RO_INITIAL | ac.A6_RES_FLAG_USR_RO_FINAL |
                     ac.A6_RES_FLAG_M3_GUARD_VERIFIED | ac.A6_RES_FLAG_ALL_FILES_VERIFIED)
            assert result["flags"] & flags == flags
    else:
        assert result["usr_ro_verified"]
    return result


@pytest.fixture
def cold_boot(tmp_path, monkeypatch, stock_build):
    entries, seeds, before, _, _ = stock_build
    monkeypatch.setattr(recovery.rk, "CACHE_DIR", tmp_path / "qemu_cache")
    cookie = os.urandom(16)
    tools = [*stock._guest_tools(tmp_path), ("extra/fixture-id", cookie, 0o400),
             ("lib/libdl.so.2", guest._extract_libdl(), 0o755),
             ("extra/health", guest.build_mock_im_elf(tmp_path), 0o755)]
    with tempfile.TemporaryDirectory(dir=tmp_path, prefix="guest-") as private:
        disk = Path(private) / "fixture.raw"
        with disk.open("xb") as dest, (recovery.rk.PART_DIR / "nflasha15").open("rb") as src:
            assert os.fstat(src.fileno()).st_size < 768 * recovery.MIB
            shutil.copyfileobj(src, dest, length=recovery.MIB)
            dest.seek(recovery.DISK_BYTES - len(cookie))
            dest.write(cookie)
        st = disk.lstat()

        def boot(name, script, *, first=False, restart=False):
            extras = [*tools, *entries]
            init = recovery._mounts(first=first) + WORKER_SETUP
            if first:
                extras.extend(seeds)
                init += f"""
mkdir -p /usr/bin /usr/lib /usr/share/app
for p in {shlex.join(before)}; do cp "/seed$p" "$p"; done
cp /extra/bootin /usr/bin/bootin.elf
chmod 0555 /usr/bin/bootin.elf
mount -o remount,ro /usr
test ! -e /usr/bin/bootin.real.elf
test ! -e /setting/a7c2_guard
cmp /extra/bootin /usr/bin/bootin.elf
"""
            init += script + ("\nexit 1\n" if restart else "\nsync\npoweroff -f\n")
            result = recovery._boot(disk, (st.st_dev, st.st_ino), init, extras, tmp_path / f"{name}.log")
            assert result.saw_restarting_system == restart and result.saw_power_down != restart, result.log[-2000:]
            return result.log

        yield boot


def _install_and_queue(boot, targets):
    log = boot("00-install", f"""
cp /extra/shim /tmp/jiritsu/a7c2_m3.shim
m3 INSTALL
{INSTALLED}
cmp /extra/rolled_back {STATE}
m3 STATUS
""", first=True)
    installed = _result(log, "INSTALL")
    status = _result(log, "STATUS")
    assert installed["wbi_dropped"] and status["guard_state_present"]
    assert status["bootin_sha256"] == installed["bootin_sha256"]
    assert status["bootin_real_sha256"] == installed["bootin_real_sha256"]

    log = boot("01-pass-and-stage", f"""
{INSTALLED}
{PASSTHROUGH}
cmp /extra/rolled_back {STATE}
{TARGETS_RO}
{recovery._checks("BEFORE", list(targets))}
mount -o remount,ro /setting
a6 PRE
cmp /extra/rolled_back {STATE}
test ! -e {FORWARD}
test ! -e {REVERSE}
test "$(cat /sys/power/image_mode)" = 2
mount -o remount,rw /setting
a6 QUEUE
cmp /extra/queued {STATE}
cmp /extra/forward {FORWARD}
cmp /extra/reverse {REVERSE}
{USR_RO}
{recovery._checks("STAGED", list(targets))}
""")
    for tag in ("BEFORE", "STAGED"):
        recovery._verify(log, tag, targets)
    pre = _result(log, "PRE", a6=True)
    staged = _result(log, "QUEUE", a6=True)
    flags = (ac.A6_RES_FLAG_WBI_DROPPED | ac.A6_RES_FLAG_STATE_ARMED |
             ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED | ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED)
    assert not pre["flags"] & flags and staged["flags"] & flags == flags


def _commit_and_request_recovery(boot, after):
    boot("02-apply", f"""
cmp /extra/queued {STATE}
cmp /extra/forward {FORWARD}
cmp /extra/reverse {REVERSE}
/usr/bin/bootin.elf
""", restart=True)
    log = boot("03-commit-and-recover", f"""
cmp /extra/ready {STATE}
test ! -e {FORWARD}
mount -o bind /extra/health /usr/bin/im.elf
/usr/bin/im.elf &
health=$!
{PASSTHROUGH}
cmp /extra/trial {STATE}
grep -q '/usr/lib/appFw.so' "/proc/$health/maps"
attempt=0
while ! cmp -s /extra/committed {STATE}; do
    attempt=$((attempt + 1))
    test "$attempt" -le 35
    sleep 1
done
{recovery._checks("COMMITTED", list(after))}
m3 UNINSTALL
{INSTALLED}
cmp /extra/committed {STATE}
cmp /extra/reverse {REVERSE}
{TARGETS_RO}
a6 PRE
a6 RESUME
cmp /extra/committed {STATE}
cp /extra/forward {FORWARD}
a6 REVERT
test ! -e {FORWARD}
cmp /extra/reverse {REVERSE}
cmp /extra/recovering {STATE}
{USR_RO}
{recovery._checks("PENDING", list(after))}
""")
    for tag in ("COMMITTED", "PENDING"):
        recovery._verify(log, tag, after)
    assert _result(log, "UNINSTALL", rc=-16)["step_failed"] == 26  # Linux EBUSY
    assert _result(log, "PRE", a6=True, rc=-16)["step_failed"] == 3
    assert _result(log, "RESUME", a6=True)["files_already_applied"] == 73
    revert = _result(log, "REVERT", a6=True)
    flags = ac.A6_RES_FLAG_STATE_ARMED | ac.A6_RES_FLAG_WBI_DROPPED | ac.A6_RES_FLAG_ROLLBACK_ARD_INSTALLED
    assert revert["flags"] & flags == flags and not revert["flags"] & ac.A6_RES_FLAG_FORWARD_ARD_INSTALLED


def test_stock_201_full_v2_lifecycle(cold_boot, stock_build):
    _, _, before, after, _ = stock_build
    _install_and_queue(cold_boot, before)
    _commit_and_request_recovery(cold_boot, after)
    cold_boot("04-rollback", f"""
cmp /extra/recovering {STATE}
test ! -e {FORWARD}
/usr/bin/bootin.elf
""", restart=True)
    log = cold_boot("05-verify-and-uninstall", f"""
cmp /extra/restored {STATE}
{recovery._checks("RESTORED", list(before))}
{INSTALLED}
touch /setting/a7c2_guard/rescue_once /setting/a7c2_guard/sen_armed
m3 UNINSTALL
cmp /extra/bootin /usr/bin/bootin.elf
test ! -e /usr/bin/bootin.real.elf
test ! -e /setting/a7c2_guard
{USR_RO}
""")
    recovery._verify(log, "RESTORED", before)
    result = _result(log, "UNINSTALL")
    assert result["wbi_dropped"] and not result["bootin_real_present"] and not result["guard_state_present"]
    assert result["bootin_sha256"] == stock.recovery.b6.sha256_path(stock.STOCK / "bootin.elf")


def test_v2_refusals_preserve_guard(stock_build, tmp_path, monkeypatch):
    entries, _, _, _, gen = stock_build
    monkeypatch.setattr(recovery.rk, "CACHE_DIR", tmp_path / "qemu_cache")
    files = {name: data for name, data, _ in entries}
    good = tx.state_bytes(gen, tx.ROLLED_BACK)
    broken = good[:-1] + bytes([good[-1] ^ 1])
    legacy = guest.at.GuardState(mode=guest.at.MODE_DISABLED, flags=0).to_bytes()
    hashes = dict(expected_stock_bootin_sha256=hashlib.sha256(files["extra/bootin"]).digest(),
                  expected_shim_sha256=hashlib.sha256(files["extra/shim"]).digest())
    extra = [*entries, ("extra/broken", broken, 0o600), ("extra/legacy", legacy, 0o600)]
    extra.append(("extra/foreign", tx.state_bytes("aa" * 32, tx.ROLLED_BACK), 0o600))
    bad_request = mc.pack_m3_request_v2(op=mc.M3_OP_STATUS_VERIFY, nonce=_nonce("BAD_WIRE"))
    extra.append(("extra/BAD_WIRE", bad_request[:-1] + bytes([bad_request[-1] ^ 1]), 0o600))
    # The outer CRC is correct so a bad state CRC must fail inside the worker.
    extra.append(("extra/BAD_INSTALL", mc.pack_m3_request_v2(
        op=mc.M3_OP_INSTALL_GUARD, nonce=_nonce("BAD_INSTALL"), state_payload=broken, **hashes), 0o600))
    extra.append(("extra/FOREIGN_INSTALL", mc.pack_m3_request_v2(
        op=mc.M3_OP_INSTALL_GUARD, nonce=_nonce("FOREIGN_INSTALL"),
        state_payload=tx.state_bytes("aa" * 32, tx.ROLLED_BACK), **hashes), 0o600))
    extra.append(("extra/ORPHAN_RB", mc.pack_m3_request_v2(
        op=mc.M3_OP_UNINSTALL_GUARD, nonce=_nonce("ORPHAN_RB"), **hashes), 0o600))
    fake_rb = files["extra/reverse"] + b"\x00\x00\x00\x00"
    extra.append(("extra/fake_reverse", fake_rb, 0o600))
    extra.append(("extra/BAD_RB_STAGE", ac.pack_a6_request_v2(
        op=ac.A6_OP_STAGE_ROLLBACK, flags=ac.A6_REQ_FLAG_WBI_DROP,
        nonce=_nonce("BAD_RB_STAGE"),
        armed_state_payload=tx.state_bytes(gen, tx.RECOVERING),
        ard_size=len(fake_rb), ard_sha256=hashlib.sha256(fake_rb).digest(),
        afd_size=0, afd_sha256=bytes(32), **hashes), 0o600))
    # Exercise every non-inactive phase, without a forward file masking the phase check.
    refusals = {"broken": -84, "legacy": -84, **{
        name: -16 for phase, name in tx.PHASES.items() if phase != tx.ROLLED_BACK
    }}
    checks = []
    for name in refusals:
        tag = name.upper()
        extra.append((f"extra/{tag}", mc.pack_m3_request_v2(
            op=mc.M3_OP_UNINSTALL_GUARD, nonce=_nonce(tag), **hashes), 0o600))
        checks.append(f"cp /extra/{name} {STATE}\nm3 {tag}\ncmp /extra/{name} {STATE}")

    init = f"""#!/bin/busybox sh
set -eu
trap 'echo FIXTURE_FAILED; poweroff -f' EXIT
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /usr
mount -t tmpfs tmpfs /setting
{WORKER_SETUP}
mkdir -p /usr/bin
cp /extra/bootin /usr/bin/bootin.elf
chmod 0555 /usr/bin/bootin.elf
mount -o remount,ro /usr
cp /extra/shim /tmp/jiritsu/a7c2_m3.shim
m3 BAD_INSTALL
cp /extra/shim /tmp/jiritsu/a7c2_m3.shim
m3 FOREIGN_INSTALL
m3 BAD_WIRE
test ! -e {STATE}
test ! -e /usr/bin/bootin.real.elf
cmp /extra/bootin /usr/bin/bootin.elf
mkdir -p /setting/a7c2_guard
cp /extra/legacy {STATE}
m3 STATUS
cp /extra/shim /tmp/jiritsu/a7c2_m3.shim
m3 INSTALL
{INSTALLED}
cmp /extra/rolled_back {STATE}
m3 DRILL
a6 NO_WBI
a6 WRONG_GEN
cmp /extra/rolled_back {STATE}
cp /extra/foreign {STATE}
a6 WRONG_PAIR
cmp /extra/foreign {STATE}
cp /extra/broken {STATE}
a6 PRE
cmp /extra/broken {STATE}
cp /extra/queued {STATE}
a6 REVERT
cmp /extra/queued {STATE}
cp /extra/hold {STATE}
a6 QUEUE
cmp /extra/hold {STATE}
test ! -e {FORWARD}
test ! -e {REVERSE}
{chr(10).join(checks)}
cp /extra/rolled_back {STATE}
cp /extra/forward {FORWARD}
m3 UNINSTALL
cmp /extra/rolled_back {STATE}
cmp /extra/forward {FORWARD}
rm -f {FORWARD} {STATE}
mkdir -p /setting/a7c2_guard/rollback
cp /extra/reverse {REVERSE}
m3 ORPHAN_RB
cmp /extra/reverse {REVERSE}
test ! -e {STATE}
cp /extra/committed {STATE}
cp /extra/fake_reverse /tmp/jiritsu/a7c2_a6.ard
cp /extra/BAD_RB_STAGE /tmp/jiritsu/a7c2_a6.req
cp /extra/a6 /tmp/jiritsu/libJit.so
/sbin/a6 BAD_RB_STAGE
cmp /extra/committed {STATE}
cmp /extra/reverse {REVERSE}
{INSTALLED}
echo REFUSALS_VERIFIED
poweroff -f
"""
    result = guest._boot_sony_with_libdl(init, extra)
    assert result.saw_power_down and not result.timed_out and "REFUSALS_VERIFIED" in result.log, result.log[-2000:]
    log = result.log
    assert _result(log, "BAD_INSTALL", rc=-84)["step_failed"] == 10
    assert _result(log, "FOREIGN_INSTALL", rc=-84)["step_failed"] == 11
    assert _result(log, "BAD_WIRE", rc=-84)["step_failed"] == 2
    assert _result(log, "STATUS")["guard_state_present"]
    assert _result(log, "INSTALL")["guard_state_present"]
    _result(log, "DRILL", rc=-95)  # Linux EOPNOTSUPP
    assert _result(log, "NO_WBI", a6=True, rc=-22)["step_failed"] == 4
    assert _result(log, "WRONG_PAIR", a6=True, rc=-84)["step_failed"] == 4
    for tag, code in (("WRONG_GEN", -84), ("PRE", -84), ("QUEUE", -16), ("REVERT", -16)):
        assert _result(log, tag, a6=True, rc=code)["step_failed"] == 3
    for name, code in refusals.items():
        assert _result(log, name.upper(), rc=code)["step_failed"] == 26
    assert _result(log, "UNINSTALL", rc=-16)["step_failed"] == 26
    assert _result(log, "ORPHAN_RB", rc=-16)["step_failed"] == 26
    assert _result(log, "BAD_RB_STAGE", a6=True, rc=-84)["step_failed"] == 4
