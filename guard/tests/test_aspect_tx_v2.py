"""Unit and 73-file Unicorn sandbox tests for Aspect6 v2 transactional boot-guard."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys

import pytest

LINUX_EIO = 5
LINUX_EBUSY = 16
LINUX_EILSEQ = 84

GUARD_DIR = Path(__file__).resolve().parent.parent
PHASE1_ROOT = GUARD_DIR.parent
sys.path.insert(0, str(GUARD_DIR / "tools"))
sys.path.insert(0, str(GUARD_DIR / "tests"))

import ard_tool as at  # noqa: E402
import aspect_transaction as tx  # noqa: E402
import build_aspect_tx_shim  # noqa: E402
from arm64_sandbox import Arm64ShimSandbox  # noqa: E402

MASTER_MANIFEST = PHASE1_ROOT / "aspect6/out/aspect6_master_manifest.json"
PROD_FWD_ARD = PHASE1_ROOT / "aspect6/out/forward_aspect6_offline_v2.ard1"
PROD_REV_ARD = PHASE1_ROOT / "aspect6/out/rollback_aspect6_offline_v2.ard1"
PROD_WORKER_SO = PHASE1_ROOT / "aspect6/applier/build/aspect6_apply_worker.so"
PROD_PROBE_SO = PHASE1_ROOT / "guard/gate1/build/gate1_probe.so"


def _add_healthy_process(root: Path) -> None:
    (root / "usr/bin").mkdir(parents=True, exist_ok=True)
    (root / "usr/bin/im.elf").write_bytes(b"ELF")
    proc_pid = root / "proc/505"
    proc_pid.mkdir(parents=True, exist_ok=True)
    (proc_pid / "exe").hardlink_to(root / "usr/bin/im.elf")
    (proc_pid / "status").write_text("Name:\tOsalMainTask\nState:\tS (sleeping)\n", encoding="utf-8")
    (proc_pid / "maps").write_text(
        "7f80000000-7f81000000 r-xp 00000000 b3:07 123 /usr/lib/appFw.so\n",
        encoding="utf-8",
    )


def _read_v2_state(root: Path, generation: str) -> dict:
    return tx.decode_state((root / "setting/a7c2_guard/state").read_bytes(), generation)


def _write_v2_state(root: Path, generation: str, phase: int, attempts: int = 0, error: int = 0) -> bytes:
    raw = tx.state_bytes(generation, phase, attempts=attempts, error=error)
    p = root / "setting/a7c2_guard/state"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(raw)
    return raw


def _disk_hashes(root: Path, targets: list[str]) -> dict[str, str]:
    return {t: hashlib.sha256((root / t.lstrip("/")).read_bytes()).hexdigest() for t in targets}


def test_production_describe_and_budget_under_1mib():
    manifest = json.loads(MASTER_MANIFEST.read_text(encoding="utf-8"))
    desc = tx.describe(PROD_FWD_ARD.read_bytes(), PROD_REV_ARD.read_bytes())
    assert desc["generation"] == manifest["transaction"]["generation"]
    assert desc["before_sha256"] == manifest["transaction"]["before_sha256"]
    assert desc["candidate_sha256"] == manifest["transaction"]["candidate_sha256"]
    assert desc["forward_sha256"] == manifest["transaction"]["forward_sha256"]
    assert desc["rollback_sha256"] == manifest["transaction"]["rollback_sha256"]
    assert len(desc["targets"]) == 73

    ledger = tx.ledger(
        desc,
        worker=PROD_WORKER_SO.stat().st_size,
        probe=PROD_PROBE_SO.stat().st_size,
    )
    assert ledger["upper_bytes"] < 1048576
    assert ledger["exclusive_limit"] == 1048576
    assert ledger["headroom_bytes"] == 1048576 - ledger["upper_bytes"]


def test_state_envelope_roundtrip_and_rejection():
    gen = hashlib.sha256(b"test-gen").hexdigest()
    for phase in range(1, 9):
        raw = tx.state_bytes(gen, phase, attempts=1 if phase in (tx.APPLYING, tx.RECOVERING) else 0, error=-5)
        assert len(raw) == 68
        decoded = tx.decode_state(raw, gen)
        assert decoded["phase"] == tx.PHASES[phase]
        assert decoded["errno"] == -5
        assert decoded["generation"] == gen

    bad_crc = bytearray(tx.state_bytes(gen, tx.QUEUED))
    bad_crc[-1] ^= 0xFF
    with pytest.raises(ValueError):
        tx.decode_state(bytes(bad_crc), gen)

    with pytest.raises(ValueError):
        tx.decode_state(tx.state_bytes(gen, tx.QUEUED), hashlib.sha256(b"other").hexdigest())

    bad_pending = bytearray(tx.state_bytes(gen, tx.COMMITTED))
    # Change boot_pending (index 4 in <8s6I32sI, byte offset 20) from 0 to 1 and recompute CRC.
    bad_pending[20] = 1
    import struct, zlib
    raw_bad = bytes(bad_pending[:-4]) + struct.pack("<I", zlib.crc32(bad_pending[:-4]))
    with pytest.raises(ValueError):
        tx.decode_state(raw_bad, gen)

    with pytest.raises(ValueError):
        tx.decode_state(tx.state_bytes(gen, tx.RECOVERING, attempts=3), gen)


def test_production_aspect_tx_shim_elf_audit():
    prod = build_aspect_tx_shim.build()
    manifest = json.loads(MASTER_MANIFEST.read_text(encoding="utf-8"))
    assert prod["elf_bytes"] <= 32768
    assert prod["simd_insn_count"] == 0
    assert prod["armv81_plus_insn_count"] == 0
    assert prod["tx_generation"] == manifest["transaction"]["generation"]
    assert prod["forward_sha256"] == manifest["transaction"]["forward_sha256"]
    assert prod["rollback_sha256"] == manifest["transaction"]["rollback_sha256"]


@pytest.fixture(scope="module")
def synthetic_73_fixture(tmp_path_factory):
    """Build a tiny 73-target fixture using the exact 73 real target paths and a fast-watchdog ELF."""
    td = tmp_path_factory.mktemp("aspect-tx-v2-synth")
    manifest = json.loads(MASTER_MANIFEST.read_text(encoding="utf-8"))
    targets = [r["target"] for r in manifest["files"]]
    assert len(targets) == 73

    before_dir = td / "before"
    after_dir = td / "after"
    before_hashes = {}
    after_hashes = {}
    fwd_specs = []
    rev_specs = []

    for idx, t in enumerate(targets):
        rel = t.lstrip("/")
        bpath = before_dir / rel
        apath = after_dir / rel
        bpath.parent.mkdir(parents=True, exist_ok=True)
        apath.parent.mkdir(parents=True, exist_ok=True)

        bdata = f"BEFORE_{idx:02d}_{t}".encode("utf-8").ljust(64, b"_")
        adata = (bdata[:16] + f"PATCH_{idx:02d}".encode("utf-8") + bdata[24:] + b"EXTENDED").ljust(72, b"+")
        bpath.write_bytes(bdata)
        apath.write_bytes(adata)

        before_hashes[t] = hashlib.sha256(bdata).hexdigest()
        after_hashes[t] = hashlib.sha256(adata).hexdigest()
        eflags = at.default_entry_flags(t)

        fwd_specs.append(at.ArdInputSpec(target_path=t, orig_path=apath, mod_path=bpath, entry_flags=eflags))
        rev_specs.append(at.ArdInputSpec(target_path=t, orig_path=bpath, mod_path=apath, entry_flags=eflags))

    fwd_ard = td / "forward.ard1"
    rev_ard = td / "rollback.ard1"
    at.pack_ard(fwd_specs, fwd_ard)
    at.pack_ard(rev_specs, rev_ard)
    fwd_bytes = fwd_ard.read_bytes()
    rev_bytes = rev_ard.read_bytes()

    desc = tx.describe(fwd_bytes, rev_bytes)
    elf_path = td / "aspect_tx_shim_synth.elf"
    build_meta = build_aspect_tx_shim.build(
        forward_ard=fwd_ard,
        rollback_ard=rev_ard,
        out_elf=elf_path,
        manifest_json=None,
        extra_cflags=["-DA6_TX_WATCHDOG_INIT_DELAY=1u", "-DA6_TX_WATCHDOG_POLLS=3u"],
    )
    return {
        "elf": elf_path,
        "targets": targets,
        "before_dir": before_dir,
        "after_dir": after_dir,
        "before_hashes": before_hashes,
        "after_hashes": after_hashes,
        "fwd_bytes": fwd_bytes,
        "rev_bytes": rev_bytes,
        "desc": desc,
        "build_meta": build_meta,
    }


def _populate_cam(tmp_path: Path, fx: dict, *, after: bool = False, include_ards: bool = False) -> Path:
    root = tmp_path / "cam"
    for d in ("usr/bin", "usr/lib", "usr/share/app", "cp", "system", "setting/a7c2_guard/rollback", "sys/power", "tmp"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "sys/power/image_drop").write_text("0\n", encoding="utf-8")
    (root / "sys/power/image_mode").write_text("2\n", encoding="utf-8")

    src_dir = fx["after_dir"] if after else fx["before_dir"]
    for t in fx["targets"]:
        dst = root / t.lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_dir / t.lstrip("/"), dst)

    if include_ards:
        (root / "setting/a7c2_guard/forward.ard1").write_bytes(fx["fwd_bytes"])
        (root / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(fx["rev_bytes"])
    return root


def test_unicorn_clean_missing_state_zero_write_passthrough(tmp_path: Path, synthetic_73_fixture: dict):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=False, include_ards=False)
    res = Arm64ShimSandbox(fx["elf"], root).run()
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert res.flash_writes == []
    assert res.child_runs == []
    assert res.usr_ro_final is True


def test_unicorn_p0_06_missing_state_dirty_target_recovers(tmp_path: Path, synthetic_73_fixture: dict):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=False, include_ards=False)
    (root / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(fx["rev_bytes"])
    # Put /usr/lib/appFw.so at its post-forward state while state file is missing -> must refuse passthrough & restore all 73.
    shutil.copyfile(fx["after_dir"] / "usr/lib/appFw.so", root / "usr/lib/appFw.so")

    res = Arm64ShimSandbox(fx["elf"], root).run()
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert res.exec_argv == ["/usr/bin/bootin.elf"]
    assert res.usr_ro_final is True
    assert _disk_hashes(root, fx["targets"]) == fx["before_hashes"]
    st = _read_v2_state(root, fx["desc"]["generation"])
    assert st["phase"] == "rolled_back"
    assert st["mode"] == at.MODE_ROLLED_BACK
    assert st["boot_pending"] == 0
    assert st["errno"] == -LINUX_EILSEQ


def test_unicorn_p0_06_corrupt_outside_delta_span_escalates_to_hold(tmp_path: Path, synthetic_73_fixture: dict):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=False, include_ards=False)
    (root / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(fx["rev_bytes"])
    # Corrupt untouched base bytes of /usr/lib/appFw.so: delta rollback catches post-write SHA-256 mismatch (-EIO)
    # and escalates after bounded retries to TX_HOLD rather than falsely committing TX_ROLLED_BACK.
    (root / "usr/lib/appFw.so").write_bytes(b"TAMPERED_PRE_BOOT_BYTES" * 4)

    b1 = Arm64ShimSandbox(fx["elf"], root).run()
    assert b1.outcome == "reboot"
    st1 = _read_v2_state(root, fx["desc"]["generation"])
    assert st1["phase"] == "recovering" and st1["attempts"] == 1 and st1["errno"] == -LINUX_EIO

    b2 = Arm64ShimSandbox(fx["elf"], root).run(run_children=True)
    assert b2.outcome == "execve" and b2.exec_argv == ["bootin.elf", "dmode=1"]
    assert b2.child_runs[0].exec_path == "/usr/bin/sen.elf"
    st2 = _read_v2_state(root, fx["desc"]["generation"])
    assert st2["phase"] == "hold" and st2["mode"] == at.MODE_RECOVERY_REQUIRED and st2["boot_pending"] == 1


def test_unicorn_p0_06_corrupt_state_and_bad_rollback_escalates_to_hold(tmp_path: Path, synthetic_73_fixture: dict):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=True, include_ards=False)
    raw = bytearray(tx.state_bytes(fx["desc"]["generation"], tx.TRIAL))
    raw[-1] ^= 0xFF
    (root / "setting/a7c2_guard/state").write_bytes(bytes(raw))
    (root / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(b"CORRUPT_ROLLBACK")

    boot1 = Arm64ShimSandbox(fx["elf"], root).run()
    assert boot1.outcome == "reboot"
    st1 = _read_v2_state(root, fx["desc"]["generation"])
    assert st1["phase"] == "recovering" and st1["attempts"] == 1 and st1["boot_pending"] == 1

    boot2 = Arm64ShimSandbox(fx["elf"], root).run(run_children=True)
    assert boot2.outcome == "execve"
    assert boot2.exec_path == "/usr/bin/bootin.real.elf"
    assert boot2.exec_argv == ["bootin.elf", "dmode=1"]
    assert boot2.child_runs[0].outcome == "execve"
    assert boot2.child_runs[0].exec_path == "/usr/bin/sen.elf"
    assert (root / "setting/sen/smode").read_bytes() == b"UU"
    st2 = _read_v2_state(root, fx["desc"]["generation"])
    assert st2["phase"] == "hold" and st2["mode"] == at.MODE_RECOVERY_REQUIRED and st2["boot_pending"] == 1


def test_unicorn_p0_06_wrong_generation_state_recovers(tmp_path: Path, synthetic_73_fixture: dict):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=True, include_ards=False)
    (root / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(fx["rev_bytes"])
    _write_v2_state(root, hashlib.sha256(b"wrong-gen").hexdigest(), tx.READY)

    res = Arm64ShimSandbox(fx["elf"], root).run()
    # Reboot targets /cp/cpapp-b.bin and /system/av-cam.bin were restored, so shim reboots cleanly.
    assert res.outcome == "reboot"
    assert res.usr_ro_final is True
    assert _disk_hashes(root, fx["targets"]) == fx["before_hashes"]
    st = _read_v2_state(root, fx["desc"]["generation"])
    assert st["phase"] == "rolled_back" and st["boot_pending"] == 0 and st["errno"] == -LINUX_EILSEQ


@pytest.mark.parametrize("fault", ["corrupt_forward", "corrupt_rollback", "corrupt_forward_crc_valid_sha_mismatch"])
def test_unicorn_p0_03_04_preflight_rejects_with_zero_target_writes(
    tmp_path: Path, synthetic_73_fixture: dict, fault: str
):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=False, include_ards=True)
    gen = fx["desc"]["generation"]
    _write_v2_state(root, gen, tx.QUEUED)

    if fault == "corrupt_forward":
        b = bytearray((root / "setting/a7c2_guard/forward.ard1").read_bytes())
        b[-5] ^= 0x5A
        (root / "setting/a7c2_guard/forward.ard1").write_bytes(bytes(b))
    elif fault == "corrupt_rollback":
        b = bytearray((root / "setting/a7c2_guard/rollback/rollback.ard1").read_bytes())
        b[-5] ^= 0x5A
        (root / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(bytes(b))
    else:
        b = bytearray((root / "setting/a7c2_guard/forward.ard1").read_bytes())
        # Corrupt a payload byte cleanly and update payload_crc32 to prove SHA-256 check catches it!
        b[128] ^= 0x01
        import struct, zlib
        b[28:32] = struct.pack("<I", zlib.crc32(b[32:]))
        (root / "setting/a7c2_guard/forward.ard1").write_bytes(bytes(b))

    res = Arm64ShimSandbox(fx["elf"], root).run()
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert res.usr_ro_final is True
    # Assert zero writes to any /usr, /cp, or /system target file.
    target_writes = [w for w in res.flash_writes if not w.startswith("/setting/a7c2_guard/")]
    assert target_writes == []
    assert _disk_hashes(root, fx["targets"]) == fx["before_hashes"]
    assert not (root / "setting/a7c2_guard/forward.ard1").exists()
    st = _read_v2_state(root, gen)
    assert st["phase"] == "rolled_back" and st["boot_pending"] == 0 and st["errno"] == -LINUX_EILSEQ


def test_unicorn_p0_04_dirty_preimage_refuses_forward_and_restores(
    tmp_path: Path, synthetic_73_fixture: dict
):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=False, include_ards=True)
    gen = fx["desc"]["generation"]
    _write_v2_state(root, gen, tx.QUEUED)
    # Put one file at post-forward state while TX_QUEUED: preflight fails & rollback restores baseline without applying forward.
    shutil.copyfile(fx["after_dir"] / "usr/lib/appFw.so", root / "usr/lib/appFw.so")

    res = Arm64ShimSandbox(fx["elf"], root).run()
    assert res.outcome == "execve"
    assert res.exec_path == "/usr/bin/bootin.real.elf"
    assert res.usr_ro_final is True
    assert _disk_hashes(root, fx["targets"]) == fx["before_hashes"]
    assert not (root / "setting/a7c2_guard/forward.ard1").exists()
    st = _read_v2_state(root, gen)
    assert st["phase"] == "rolled_back" and st["boot_pending"] == 0 and st["errno"] == -LINUX_EILSEQ


def test_unicorn_p0_04_mid_forward_power_cut_rolls_back(tmp_path: Path, synthetic_73_fixture: dict):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=False, include_ards=True)
    gen = fx["desc"]["generation"]
    _write_v2_state(root, gen, tx.QUEUED)

    cut = Arm64ShimSandbox(fx["elf"], root, fail_after_target_pwrite=2).run()
    assert cut.outcome == "power_cut"
    st_cut = _read_v2_state(root, gen)
    assert st_cut["phase"] == "applying" and st_cut["boot_pending"] == 1
    assert (root / "setting/a7c2_guard/rollback/rollback.ard1").read_bytes() == fx["rev_bytes"]

    rec = Arm64ShimSandbox(fx["elf"], root).run()
    assert rec.outcome in ("execve", "reboot")
    assert rec.usr_ro_final is True
    assert _disk_hashes(root, fx["targets"]) == fx["before_hashes"]
    st_rec = _read_v2_state(root, gen)
    assert st_rec["phase"] == "rolled_back" and st_rec["boot_pending"] == 0


def test_unicorn_p0_05_rollback_failure_retries_and_holds_persistently(
    tmp_path: Path, synthetic_73_fixture: dict
):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=True, include_ards=False)
    gen = fx["desc"]["generation"]
    (root / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(fx["rev_bytes"])
    # Corrupt rollback.ard1 after staging TX_RECOVERING.
    b = bytearray(fx["rev_bytes"])
    b[-3] ^= 0xFF
    (root / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(bytes(b))
    _write_v2_state(root, gen, tx.APPLYING)

    # Attempt 1 fails -> stays TX_RECOVERING (attempts=1), reboots, NEVER execs bootin.real.elf.
    b1 = Arm64ShimSandbox(fx["elf"], root).run()
    assert b1.outcome == "reboot"
    st1 = _read_v2_state(root, gen)
    assert st1["phase"] == "recovering" and st1["attempts"] == 1 and st1["boot_pending"] == 1

    # Attempt 2 fails -> exhausts retries into TX_HOLD + software fastboot.
    b2 = Arm64ShimSandbox(fx["elf"], root).run(run_children=True)
    assert b2.outcome == "execve"
    assert b2.exec_path == "/usr/bin/bootin.real.elf"
    assert b2.exec_argv == ["bootin.elf", "dmode=1"]
    assert b2.child_runs[0].exec_path == "/usr/bin/sen.elf"
    st2 = _read_v2_state(root, gen)
    assert st2["phase"] == "hold" and st2["mode"] == at.MODE_RECOVERY_REQUIRED and st2["boot_pending"] == 1

    # Subsequent cold boot must remain in TX_HOLD and enter software fastboot again.
    b3 = Arm64ShimSandbox(fx["elf"], root).run(run_children=True)
    assert b3.outcome == "execve"
    assert b3.exec_path == "/usr/bin/bootin.real.elf"
    assert b3.exec_argv == ["bootin.elf", "dmode=1"]
    assert b3.child_runs[0].exec_path == "/usr/bin/sen.elf"
    st3 = _read_v2_state(root, gen)
    assert st3["phase"] == "hold" and st3["mode"] == at.MODE_RECOVERY_REQUIRED and st3["boot_pending"] == 1


def test_unicorn_p0_05_usr_ro_remount_busy_refuses_normal_boot(tmp_path: Path, synthetic_73_fixture: dict):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=True, include_ards=False)
    gen = fx["desc"]["generation"]
    (root / "setting/a7c2_guard/rollback/rollback.ard1").write_bytes(fx["rev_bytes"])
    _write_v2_state(root, gen, tx.APPLYING)

    b1 = Arm64ShimSandbox(fx["elf"], root, usr_ro_remount_busy_attempts=5).run()
    assert b1.outcome == "reboot"
    st1 = _read_v2_state(root, gen)
    assert st1["phase"] == "recovering" and st1["attempts"] == 1 and st1["boot_pending"] == 1
    assert st1["errno"] == -LINUX_EBUSY


def test_unicorn_full_happy_path_commit_and_steady_passthrough(tmp_path: Path, synthetic_73_fixture: dict):
    fx = synthetic_73_fixture
    root = _populate_cam(tmp_path, fx, after=False, include_ards=True)
    gen = fx["desc"]["generation"]
    _write_v2_state(root, gen, tx.QUEUED)

    # Boot 1: TX_QUEUED -> verify_ard_pair_streaming -> TX_APPLYING -> apply 73/73 -> TX_READY -> reboot
    b1 = Arm64ShimSandbox(fx["elf"], root).run()
    assert b1.outcome == "reboot"
    assert b1.usr_ro_final is True
    assert not (root / "setting/a7c2_guard/forward.ard1").exists()
    assert _disk_hashes(root, fx["targets"]) == fx["after_hashes"]
    st1 = _read_v2_state(root, gen)
    assert st1["phase"] == "ready" and st1["boot_pending"] == 1

    # Boot 2: TX_READY -> TX_TRIAL + healthy im.elf watchdog -> TX_COMMITTED (boot_pending=0)
    _add_healthy_process(root)
    b2 = Arm64ShimSandbox(fx["elf"], root).run(run_children=True)
    assert b2.outcome == "execve"
    assert b2.exec_path == "/usr/bin/bootin.real.elf"
    assert b2.exec_argv == ["/usr/bin/bootin.elf"]
    assert len(b2.child_runs) == 1
    assert b2.child_runs[0].outcome == "exit" and b2.child_runs[0].exit_code == 0
    assert b2.child_runs[0].nanosleeps == [1, 1]
    st2 = _read_v2_state(root, gen)
    assert st2["phase"] == "committed" and st2["boot_pending"] == 0 and st2["errno"] == 0

    # Boot 3: TX_COMMITTED steady-state zero-write passthrough
    b3 = Arm64ShimSandbox(fx["elf"], root).run(run_children=True)
    assert b3.outcome == "execve"
    assert b3.exec_path == "/usr/bin/bootin.real.elf"
    assert b3.flash_writes == []
    assert b3.child_runs == []
