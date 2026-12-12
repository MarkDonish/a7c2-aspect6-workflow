"""Aspect6 Track 6 integration tests (pure offline, ASPECT6_LIVE_DEVICE_ENABLED = False).

1. Master manifest invariants: 73 files, 6 layers, < 1 MiB forward write + ARD1, custom looks.
2. Host ARD1 rollback restores 73/73 files to the 2026-11-23 live baseline SHA-256s.
3. Sony A7C II 2.01 real vmlinux.bin (Linux 4.9.337-scel+) QEMU drill: the real AArch64
   bootin_shim applies rollback_aspect6_live_20261123.ard1 in-kernel (with its own
   per-file post-restore SHA-256 verification) and every file is cross-checked by md5sum.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

import pytest

WORKSPACE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WORKSPACE / "guard/tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ard_tool as at  # noqa: E402
import build_aspect6_all as b6  # noqa: E402
import run_sony_kernel_qemu as rk  # noqa: E402

BUDGET = 1024 * 1024


@pytest.mark.parametrize("field", ["model", "firmware_version_confirmed", "version", "region"])
def test_gate1_identity_rejected_before_layer_reads(monkeypatch, tmp_path, field):
    camera = b6.SPEC["camera"]
    source = {"firmware_version_confirmed": camera["firmware_version"], "identity": {
        "model": camera["model"], "version": camera["internal_version"],
        "region": camera["region"], "serial_sha256": "a" * 64,
    }}
    target = source if field == "firmware_version_confirmed" else source["identity"]
    target[field] = "unsupported"
    (tmp_path / "gate1_manifest.json").write_text(json.dumps(source), encoding="utf-8")
    monkeypatch.setattr(b6, "LIVE_DIR", tmp_path / "original")
    monkeypatch.setattr(b6, "ASPECT6", tmp_path / "missing-layers")
    with pytest.raises(ValueError, match="Unsupported Gate 1"):
        b6.file_plan()


def test_late_preimage_mismatch_preserves_previous_stage(monkeypatch, tmp_path):
    baseline = tmp_path / "before"
    patched = tmp_path / "after"
    baseline.write_bytes(b"a")
    patched.write_bytes(b"b")
    previous = tmp_path / "previous-stage"
    previous.mkdir()
    sentinel = previous / "result"
    sentinel.write_bytes(b"previous")
    entries = [{"target": f"/usr/lib/fixture{i}", "live": baseline, "patched": patched,
                "live_size": 1, "live_sha256": b6.sha256_path(baseline),
                "patched_sha256": b6.sha256_path(patched)} for i in range(73)]
    entries[-1]["live_sha256"] = "0" * 64
    monkeypatch.setattr(b6, "file_plan", lambda: entries)
    monkeypatch.setattr(b6, "FS_DIR", previous)
    with pytest.raises(AssertionError, match="live sha mismatch"):
        b6.build()
    assert sentinel.read_bytes() == b"previous"


def test_failed_generation_publish_restores_all_outputs(monkeypatch, tmp_path):
    out = tmp_path / "out"
    stage = tmp_path / "stage"
    for folder, value in ((out, b"old"), (stage, b"new")):
        (folder / "fs").mkdir(parents=True)
        for item in ("fs/image", "forward", "rollback", "manifest"):
            (folder / item).write_bytes(value)
    monkeypatch.setattr(b6, "OUT_DIR", out)
    monkeypatch.setattr(b6, "FS_DIR", out / "fs")
    monkeypatch.setattr(b6, "FORWARD_PATH", out / "forward")
    monkeypatch.setattr(b6, "ARD_PATH", out / "rollback")
    monkeypatch.setattr(b6, "MASTER_MANIFEST", out / "manifest")
    replace = Path.replace

    def fail_manifest(source, destination):
        if source == stage / "manifest":
            raise OSError("simulated publish failure")
        return replace(source, destination)

    monkeypatch.setattr(Path, "replace", fail_manifest)
    with pytest.raises(OSError, match="simulated publish failure"):
        b6._publish_generation(stage)
    assert all((out / item).read_bytes() == b"old" for item in ("fs/image", "forward", "rollback", "manifest"))
    assert not list(out.glob(".previous-*"))


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "linked-directory"])
def test_photo_output_rejects_link_without_modifying_source(tmp_path, kind):
    from offline_paths import write_output

    saved = tmp_path / "saved"
    saved.mkdir()
    original = saved / "bank"
    original.write_bytes(b"unchanged")
    target = tmp_path / "out" / "bank"
    if kind == "linked-directory":
        target.parent.symlink_to(saved, target_is_directory=True)
    else:
        target.parent.mkdir()
        if kind == "hardlink":
            target.hardlink_to(original)
        else:
            target.symlink_to(original)
    with pytest.raises(ValueError, match="link"):
        write_output(target, b"new")
    assert original.read_bytes() == b"unchanged"


@pytest.fixture(scope="module")
def manifest() -> dict:
    return b6.build()


def test_live_device_lock_is_off(manifest: dict) -> None:
    assert b6.ASPECT6_LIVE_DEVICE_ENABLED is False
    assert manifest["live_device_enabled"] is False


def test_master_manifest_73_files_and_budget(manifest: dict) -> None:
    assert manifest["file_count"] == 73
    assert manifest["files"][0]["target"] == "/cp/cpapp-b.bin"
    assert manifest["files"][1]["target"] == "/system/av-cam.bin"
    assert all(f["layer"] == "resources_string" for f in manifest["files"][2:70])
    assert manifest["files"][70]["target"] == "/usr/share/app/image_00_32_IPSX.uxc"
    assert manifest["files"][-2]["target"] == "/usr/lib/libmpr.so"
    assert manifest["files"][-1]["target"] == "/usr/lib/appFw.so"
    assert manifest["layers"] == {
        "ap": 1, "cp": 1, "avcam": 1, "mpr": 1, "resources_image": 1, "resources_string": 68,
    }
    assert manifest["forward_write_bytes_total"] < BUDGET
    assert manifest["rollback_ard1"]["size_bytes"] < BUDGET
    assert manifest["rollback_ard1"]["files"] == 73
    assert manifest["forward_ard1"]["files"] == 73
    assert manifest["forward_ard1"]["size_bytes"] < BUDGET
    fwd_ard = b6.FORWARD_PATH.read_bytes()
    assert len(fwd_ard) == manifest["forward_ard1"]["size_bytes"]
    assert hashlib.sha256(fwd_ard).hexdigest() == manifest["forward_ard1"]["sha256"]
    assert len(manifest["transaction"]["generation"]) == 64
    assert manifest["logical_write_budget"]["upper_bytes"] < BUDGET
    assert manifest["host_byte_roundtrip_files"] == 73
    ard = b6.ARD_PATH.read_bytes()
    assert len(ard) == manifest["rollback_ard1"]["size_bytes"]
    assert hashlib.sha256(ard).hexdigest() == manifest["rollback_ard1"]["sha256"]
    parsed = at.parse_ard(ard)
    assert len(parsed["files"]) == 73
    assert manifest["rollback_ard1"]["reboot_required_targets"] == [
        "/cp/cpapp-b.bin",
        "/system/av-cam.bin",
    ]
    by_target = {f["target"]: f for f in manifest["files"]}
    for entry in parsed["files"]:
        tp = entry["target_path"]
        f = by_target[tp]
        assert entry["orig_size"] == f["live_size"]
        assert entry["orig_sha256"].hex() == f["live_sha256"]
        assert tp.startswith(at.SAFE_PREFIXES)
        if tp in at.PRE_LINUX_REBOOT_TARGETS:
            assert (entry["entry_flags"] & at.ARD_ENTRY_REQUIRES_REBOOT) != 0
            assert (entry["entry_flags"] & at.ARD_ENTRY_ON_USR) == 0
        else:
            assert tp.startswith("/usr/")
            assert (entry["entry_flags"] & at.ARD_ENTRY_ON_USR) != 0
            assert (entry["entry_flags"] & at.ARD_ENTRY_REQUIRES_REBOOT) == 0
    for f in manifest["files"]:
        staged = b6.FS_DIR / f["target"].lstrip("/")
        assert staged.stat().st_size == f["patched_size"]
        assert b6.sha256_path(staged) == f["patched_sha256"]
        assert f["patched_sha256"] != f["live_sha256"]


def test_custom_looks_and_cross_layer(manifest: dict) -> None:
    cl = manifest["custom_look_preservation"]
    assert cl["ap"] == {"spans": 38, "identical": 38}
    assert cl["cp"] == {"spans": 37, "identical": 37}
    assert cl["image_records"]["records"] == cl["image_records"]["identical"] >= 3
    assert cl["resources_manifest_all_6_custom_looks_preserved"] is True
    cx = manifest["cross_layer"]
    assert cx["ratios"] == 6 and cx["size_pairs"] == 18 and cx["ap_hooks"] == 45
    assert cx["string_labels"] == ["17:6", "65:24", "5:4", "7:6", "21:9", "2.35:1"]


def test_host_rollback_restores_73_of_73(manifest: dict) -> None:
    assert manifest["host_rollback"]["restored_sha256_match"] == 73
    # Re-run independently on a fresh scratch copy (idempotency: second apply = already_restored)
    with tempfile.TemporaryDirectory(prefix="aspect6_rb2_") as td:
        root = Path(td)
        shutil.copytree(b6.FS_DIR, root, dirs_exist_ok=True)
        first = at.apply_ard_host(b6.ARD_PATH, root)
        assert sum(r["status"] == "restored" for r in first) == 73
        for f in manifest["files"]:
            assert b6.sha256_path(root / f["target"].lstrip("/")) == f["live_sha256"]
        second = at.apply_ard_host(b6.ARD_PATH, root)
        assert all(r["status"] == "already_restored" for r in second)


MOCK_SEN = b"#!/bin/busybox sh\necho SEN_ELF_MARKER\n"


def test_sony_kernel_qemu_73_file_rollback_drill(manifest: dict) -> None:
    assert rk.QEMU_BIN.exists() and rk.DTC_BIN.exists() and rk.SHIM_ELF.exists()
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

    def _run_qemu_drill(*, pre_linux_already_live: bool) -> str:
        extra = [
            ("extra/mock_bootin_real.sh", b"#!/bin/busybox sh\necho BOOTIN_REAL_OK\n", 0o755),
            ("extra/mock_sen.sh", MOCK_SEN, 0o755),
            ("extra/rollback.ard1", b6.ARD_PATH.read_bytes(), 0o644),
            ("extra/init.state", init_st.to_bytes(), 0o644),
            ("extra/expected.state", expected_st.to_bytes(), 0o644),
        ]
        for f in manifest["files"]:
            if pre_linux_already_live and f["target"] in at.PRE_LINUX_REBOOT_TARGETS:
                src = b6.LIVE_DIR / Path(f["target"]).name
            else:
                src = b6.FS_DIR / f["target"].lstrip("/")
            extra.append((f"extra/fs{f['target']}", src.read_bytes(), 0o644))

        targets = " ".join(f["target"] for f in manifest["files"])
        init_sh = f"""#!/bin/busybox sh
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
for t in {targets}; do cp /extra/fs$t $t || echo "STAGE_FAIL $t"; rm -f /extra/fs$t; done
cp /extra/rollback.ard1 /setting/a7c2_guard/rollback/rollback.ard1
cp /extra/init.state /setting/a7c2_guard/state
mount -o remount,ro /usr
echo "UNAME=$(/bin/busybox uname -r)"
for t in {targets}; do echo "PRE_MD5 $(md5sum $t)"; done
(/usr/bin/bootin.elf)
echo "DRILL_RC=$?"
if touch /usr/ro_probe_after 2>/dev/null; then echo "ERR_USR_LEFT_RW_AFTER"; else echo "USR_CONFIRMED_RO_AFTER"; fi
for t in {targets}; do echo "POST_MD5 $(md5sum $t)"; done
if cmp /setting/a7c2_guard/state /extra/expected.state; then echo "DRILL_STATE_EXACT_MATCH"; else echo "DRILL_STATE_MISMATCH"; fi
echo "DRILL_DONE"
poweroff -f
"""
        res = rk.boot_sony_kernel(init_sh, extra_files=extra, timeout_sec=240)
        assert not res.timed_out, res.log[-3000:]
        assert "UNAME=4.9.337-scel+" in res.log
        assert "STAGE_FAIL" not in res.log
        if not pre_linux_already_live:
            assert res.saw_restarting_system
            assert "BOOTIN_REAL_OK" not in res.log
            assert "SEN_ELF_MARKER" not in res.log
        else:
            assert res.saw_power_down
            assert not res.saw_restarting_system
            assert "DRILL_DONE" in res.log
        return res.log

    # Sub-boot A: all 73 files patched -> Pre-Linux CP/AVCAM ARD_ENTRY_REQUIRES_REBOOT triggers SYS_reboot
    log_a = _run_qemu_drill(pre_linux_already_live=False)

    # Sub-boot B: CP/AVCAM already live (needs_reboot=0), 71 /usr files patched -> completes in-boot rollback & 73/73 md5sum check
    log_b = _run_qemu_drill(pre_linux_already_live=True)
    (b6.OUT_DIR / "qemu_rollback_drill.log").write_text(
        "=== SUB_BOOT_A_PRE_LINUX_REBOOT ===\n" + log_a + "\n=== SUB_BOOT_B_73_FILE_MD5 ===\n" + log_b,
        encoding="utf-8",
    )

    def md5_map(log: str, prefix: str) -> dict[str, str]:
        out = {}
        for line in log.splitlines():
            line = line.strip()
            if line.startswith(prefix + " "):
                parts = line.split()
                if len(parts) >= 3:
                    out[parts[2]] = parts[1]
        return out

    pre_a = md5_map(log_a, "PRE_MD5")
    pre_b, post_b = md5_map(log_b, "PRE_MD5"), md5_map(log_b, "POST_MD5")
    assert len(pre_a) == 73 and len(pre_b) == 73 and len(post_b) == 73
    for f in manifest["files"]:
        assert pre_a[f["target"]] == f["patched_md5"], f["target"]
        if f["target"] in at.PRE_LINUX_REBOOT_TARGETS:
            assert pre_b[f["target"]] == f["live_md5"], f["target"]
        else:
            assert pre_b[f["target"]] == f["patched_md5"], f["target"]
        assert post_b[f["target"]] == f["live_md5"], f["target"]
    assert "DRILL_STATE_EXACT_MATCH" in log_b
    assert "USR_CONFIRMED_RO_AFTER" in log_b
    assert "BOOTIN_REAL_OK" in log_b
