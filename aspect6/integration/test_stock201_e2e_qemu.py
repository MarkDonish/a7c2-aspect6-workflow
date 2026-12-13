"""Offline owner builds and three cold boots per stock recovery scenario."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

import pytest

from aspect6.config.offline_paths import WORKSPACE, find_string_uxc_dir
from aspect6.integration import test_persistent_recovery as recovery
from aspect6.tools import build_universal as universal

at = recovery.at
tx = recovery.tx
STOCK = WORKSPACE / "backups/stock_201_20261028/original"
CP = "cpapp-b.bin"


@pytest.fixture(autouse=True)
def private_outputs(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(recovery.rk, "CACHE_DIR", tmp_path / "qemu_cache")
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setenv("ZIG_GLOBAL_CACHE_DIR", str(tmp_path / "zig-global"))
    monkeypatch.setenv("ZIG_LOCAL_CACHE_DIR", str(tmp_path / "zig-local"))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _check_build(out, summary, profile):
    assert universal.ASPECT6_LIVE_DEVICE_ENABLED is summary["live_device_enabled"] is False
    assert summary == _read(out / "universal_build_summary.json")
    assert summary["resolved_profile"] == profile
    assert summary["preflight"] == _read(out / "preflight_report.json")
    classification = "compatible_custom_201" if profile == "custom_201" else profile
    assert summary["preflight"]["classification"] == classification
    assert summary["conflicts"] == summary["preflight"]["conflicts"] == []
    assert classification in (out / "preflight_report.md").read_text()
    bundle = out / "bundle"
    manifest = _read(bundle / "aspect6_master_manifest.json")
    assert manifest["profile"] == profile and manifest["live_device_enabled"] is False
    forward = (bundle / "forward_aspect6_offline_v2.ard1").read_bytes()
    reverse = (bundle / "rollback_aspect6_offline_v2.ard1").read_bytes()
    desc = tx.describe(forward, reverse)
    gen = desc["generation"]
    assert gen == manifest["transaction"]["generation"] == manifest["tx_generation"] == summary["tx_generation"]
    assert summary["bytes_worst_case"] == tx.ledger(desc)["upper_bytes"] < 1024**2
    assert manifest["logical_write_budget"]["upper_bytes"] == summary["bytes_worst_case"]
    assert summary["host_roundtrip"] == manifest["host_roundtrip"] == {
        "forward_sha256_match": 73, "rollback_sha256_match": 73, "status": "PASS",
    }
    assert manifest["host_byte_roundtrip_files"] == manifest["host_rollback"]["restored_sha256_match"] == 73
    assert manifest["file_count"] == manifest["forward_afd1"]["files"] == 73
    afd = bundle / "forward_aspect6_offline_v2.afd1"
    assert recovery.b6.sha256_path(afd) == manifest["forward_afd1"]["sha256"]
    shim = (out / "guard/aspect_tx_shim.elf").read_bytes()
    meta = _read(out / "guard/aspect_tx_build_manifest.json")
    assert meta["tx_generation"] == gen and meta["elf_bytes"] == len(shim) <= 32768
    assert hashlib.sha256(shim).hexdigest() == meta["elf_sha256"] == summary["shim_elf_sha256"]
    assert meta["simd_insn_count"] == meta["armv81_plus_insn_count"] == 0
    report = (out / "UNIVERSAL_BUILD_REPORT.md").read_text()
    assert all(value in report for value in (profile, gen, meta["elf_sha256"], "73/73"))
    for path in (*out.rglob("*.json"), *out.rglob("*.md")):
        text = path.read_text()
        assert str(out) not in text and str(WORKSPACE) not in text
    return manifest, forward, reverse, shim


def _guest_tools(tmp_path):
    tools = []
    for source, name in (
        (recovery.HERE / "guest_fixture_disk.c", "fixture_disk"),
        (WORKSPACE / "aspect6/applier/tests/guest_sha256sum.c", "fixture_sha"),
    ):
        binary = tmp_path / name
        subprocess.run(
            [sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-musl",
             "-static", "-Os", "-Wall", "-Wextra", "-Werror", "-I", str(WORKSPACE / "guard/src"),
             str(source), "-o", str(binary)], check=True, cwd=tmp_path,
        )
        tools.append((f"sbin/{name}", binary.read_bytes(), 0o755))
    return tools


def _seed_stock(bundle, manifest, forward, reverse):
    seeds, before, after = [], {}, {}
    bank = find_string_uxc_dir(STOCK)
    for row in manifest["files"]:
        target = row["target"]
        at.validate_target_path(target)
        directory = bank if row["layer"] == "resources_string" else STOCK
        data = (directory / Path(target).name).read_bytes()
        before[target] = hashlib.sha256(data).hexdigest()
        after[target] = recovery.b6.sha256_path(bundle / "fs" / target.lstrip("/"))
        assert (before[target], after[target]) == (row["live_sha256"], row["patched_sha256"])
        seeds.append((f"seed{target}", data, 0o600))
    assert len(before) == len(after) == 73
    for raw, expected in ((forward, after), (reverse, before)):
        assert {f["target_path"]: f["orig_sha256"].hex() for f in at.parse_ard(raw)["files"]} == expected
    return seeds, before, after


def _boot_forward(run, tools, seeds, targets, gen, forward, reverse, shim, *, missing_im):
    entries = [*tools, *seeds,
               ("extra/shim", shim, 0o755),
               ("extra/real", recovery.MOCK_LOADER, 0o755),
               ("extra/sen", recovery.MOCK_SEN, 0o755),
               ("extra/reverse", reverse, 0o600),
               ("extra/forward", forward, 0o600),
               ("extra/queued", tx.state_bytes(gen, tx.QUEUED), 0o600)]
    init = recovery._mounts(first=True) + f"""
mkdir -p /setting/a7c2_guard/rollback /usr/bin /usr/lib /usr/share/app
for p in {shlex.join(targets)}; do cp "/seed$p" "$p"; done
cp /extra/shim /usr/bin/bootin.elf
cp /extra/real /usr/bin/bootin.real.elf
cp /extra/sen /usr/bin/sen.elf
chmod 0555 /usr/bin/bootin.elf /usr/bin/bootin.real.elf /usr/bin/sen.elf
{"mv /usr/bin/im.elf /usr/bin/im.elf.fixture" if missing_im else ""}
cp /extra/reverse {recovery.REVERSE}
cp /extra/forward {recovery.FORWARD}
cp /extra/queued {recovery.STATE}
mount -o remount,ro /usr
sync
{recovery._checks("BEFORE", targets)}
echo FORWARD_VIA_ASPECT_TX_V2
/usr/bin/bootin.elf
exit 1
"""
    boot = run(init, entries, "01-forward.log")
    assert boot.saw_restarting_system and not boot.saw_power_down
    assert "FORWARD_VIA_ASPECT_TX_V2" in boot.log and "FIXTURE_REAL_BOOTIN" not in boot.log
    return boot.log


def _boot_fault(run, tools, patched, gen, corrupt):
    ready = tx.state_bytes(gen, tx.READY)
    extras = [*tools, ("extra/ready", ready, 0o600)]
    init = recovery._mounts() + f"""
test ! -e {recovery.FORWARD}
cmp {recovery.STATE} /extra/ready
{recovery._checks("AFTER_FORWARD", list(patched))}
"""
    if corrupt:
        broken = bytearray(ready)
        broken[-1] ^= 0xFF
        extras.append(("extra/broken", bytes(broken), 0o600))
        init += f"""cp /extra/broken {recovery.STATE}
sync
cmp {recovery.STATE} /extra/broken
echo CORRUPT_CRC
/usr/bin/bootin.elf
exit 1
"""
    else:
        extras.append(("extra/trial", tx.state_bytes(gen, tx.TRIAL), 0o600))
        init += f"""test ! -e /usr/bin/im.elf
/usr/bin/bootin.elf
cmp {recovery.STATE} /extra/trial
echo TX_TRIAL_MISSING_IM
sleep 200
exit 1
"""
    boot = run(init, extras, "02-active.log")
    recovery._verify(boot.log, "AFTER_FORWARD", patched)
    assert boot.saw_restarting_system and not boot.saw_power_down
    if corrupt:
        assert "CORRUPT_CRC" in boot.log and "FIXTURE_REAL_BOOTIN" not in boot.log
    else:
        assert "TX_TRIAL_MISSING_IM" in boot.log and "FIXTURE_REAL_BOOTIN args=" in boot.log


def _boot_recovered(run, tools, before, gen, error):
    rolled = tx.state_bytes(gen, tx.ROLLED_BACK, error=-error)
    init = recovery._mounts() + f"""
{recovery._checks("COLD_IN", list(before))}
cmp {recovery.STATE} /extra/rolled-back
/usr/bin/bootin.elf
cmp {recovery.STATE} /extra/rolled-back
test ! -e {recovery.FORWARD}
grep ' /usr ' /proc/mounts | grep -q ' ro[, ]'
{recovery._checks("RECOVERED", list(before))}
echo TX_ROLLED_BACK_ERRNO=-{error}_USR_RO
poweroff -f
"""
    boot = run(init, [*tools, ("extra/rolled-back", rolled, 0o600)], "03-recovered.log")
    assert boot.returncode == 0 and boot.saw_power_down and not boot.saw_restarting_system
    assert f"TX_ROLLED_BACK_ERRNO=-{error}_USR_RO" in boot.log
    assert "FIXTURE_REAL_BOOTIN args=" in boot.log.splitlines()
    assert "FIXTURE_SEN_FASTBOOT" not in boot.log
    for tag in ("COLD_IN", "RECOVERED"):
        recovery._verify(boot.log, tag, before)


def _scenario(directory, guest_tools, stock, gen, forward, reverse, shim, *, corrupt):
    directory.mkdir()
    seeds, before, after = stock
    cookie = os.urandom(16)
    tools = [*guest_tools, ("extra/fixture-id", cookie, 0o400)]
    with tempfile.TemporaryDirectory(dir=directory, prefix="disk-") as private:
        disk = Path(private) / "fixture.raw"
        with disk.open("xb") as output, (recovery.rk.PART_DIR / "nflasha15").open("rb") as source:
            assert os.fstat(source.fileno()).st_size < 768 * recovery.MIB
            shutil.copyfileobj(source, output, length=recovery.MIB)
            output.seek(recovery.DISK_BYTES - len(cookie))
            output.write(cookie)
        stat = disk.lstat()

        def run(init, extras, log):
            return recovery._boot(disk, (stat.st_dev, stat.st_ino), init, extras, directory / log)

        log = _boot_forward(run, tools, seeds, list(before), gen, forward, reverse, shim, missing_im=not corrupt)
        recovery._verify(log, "BEFORE", before)
        _boot_fault(run, tools, after, gen, corrupt)
        error = recovery.LINUX_EILSEQ if corrupt else recovery.LINUX_ETIMEDOUT
        _boot_recovered(run, tools, before, gen, error)


def test_universal_build_stock_201_and_sony_qemu_recovery(tmp_path):
    out = tmp_path / "stock_bundle"
    summary = universal.run_universal_build(baseline_dir=STOCK, out_dir=out, profile="auto")
    manifest, forward, reverse, shim = _check_build(out, summary, "stock_201")
    preservation = manifest["custom_look_preservation"]
    assert preservation["all_spans_byte_identical"] is True
    assert preservation["ap"]["spans"] == preservation["cp"]["spans"] == 0
    stock = _seed_stock(out / "bundle", manifest, forward, reverse)
    tools = _guest_tools(tmp_path)
    for name, corrupt in (("stock_201_real_forward_missing_im", False), ("stock_201_corrupt_state_p0_06", True)):
        _scenario(tmp_path / name, tools, stock, summary["tx_generation"], forward, reverse, shim, corrupt=corrupt)


def test_universal_build_custom_201_preserves_third_party_mod_and_rejects_conflict(tmp_path):
    baseline = shutil.copytree(STOCK, tmp_path / "original")
    (baseline / "uxc").rename(baseline / "resources")
    marker = b"Aspect6-owner-marker".ljust(32, b"!")
    with (baseline / CP).open("r+b") as stream:
        stream.seek(0x8000)
        stream.write(marker)
    out = tmp_path / "custom_bundle"
    summary = universal.run_universal_build(baseline, out, profile="auto", build_shim=True)
    manifest, _, _, _ = _check_build(out, summary, "custom_201")
    assert manifest["camera"]["serial_sha256"] == "0" * 64
    assert manifest["custom_look_preservation"]["cp"] == {"spans": 1, "identical": 1}
    bundle = out / "bundle"
    assert (bundle / "fs/cp" / CP).read_bytes()[0x8000:0x8020] == marker
    scratch = shutil.copytree(bundle / "fs", tmp_path / "rollback")
    restored = at.apply_ard_host(bundle / "rollback_aspect6_offline_v2.ard1", scratch)
    assert len(restored) == 73 and all(row["status"] == "restored" for row in restored)
    assert (scratch / "cp" / CP).read_bytes()[0x8000:0x8020] == marker
    assert recovery.b6.sha256_path(scratch / "cp" / CP) == recovery.b6.sha256_path(baseline / CP)
    with pytest.raises(ValueError, match="stock_201"):
        universal.run_universal_build(baseline, tmp_path / "mismatch", profile="stock_201")
    assert not (tmp_path / "mismatch/layers").exists()
    with (baseline / CP).open("r+b") as stream:
        stream.seek(0x13800)
        stream.write(b"\x01")
    blocked = tmp_path / "blocked"
    result = subprocess.run(
        [sys.executable, "-B", universal.__file__, "--baseline-dir", str(baseline), "--out-dir", str(blocked)],
        text=True, capture_output=True, check=False,
    )
    assert result.returncode == 2, result.stderr
    assert {path.name for path in blocked.iterdir()} == {"preflight_report.json", "preflight_report.md"}
    report = _read(blocked / "preflight_report.json")
    assert report["classification"] == "conflict_blocked"
    assert any(c["code"] == "nonzero_cave" and c["offset"] == "0x13800" for c in report["conflicts"])
