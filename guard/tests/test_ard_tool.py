"""Unit & real-firmware 145 MiB stress tests for ard_tool.py."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import struct
import sys
import zlib

import pytest

GUARD_DIR = Path(__file__).resolve().parent.parent
PHASE1_ROOT = GUARD_DIR.parent
TARGETS_DIR = PHASE1_ROOT / "extracted/targets"
sys.path.insert(0, str(GUARD_DIR / "tools"))
sys.path.insert(0, str(PHASE1_ROOT / "aspect6/applier/tools"))

import ard_tool as at  # noqa: E402
import applier_codec as ac  # noqa: E402


def _sha256(p: Path) -> bytes:
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").digest()


def test_guard_state_roundtrip_and_crc_reject():
    st = at.GuardState(
        mode=at.MODE_FLASH_DELTA,
        boot_pending=1,
        rollback_attempts=1,
        max_rollback_retry=2,
        flags=at.FLAG_WBI_DROP | at.FLAG_REBOOT_ON_ROLLBACK,
        health_delay_sec=30,
        last_event=at.EVENT_ARMED_FLASH,
        last_errno=-5,
        boot_count=7,
    )
    raw = st.to_bytes()
    assert len(raw) == 64
    parsed = at.GuardState.from_bytes(raw)
    assert parsed == st

    bad = bytearray(raw)
    bad[16] ^= 0x01
    with pytest.raises(ValueError, match="CRC mismatch"):
        at.GuardState.from_bytes(bytes(bad))

    bad_magic = b"BADMAGIC" + raw[8:]
    with pytest.raises(ValueError, match="magic"):
        at.GuardState.from_bytes(bad_magic)


def test_synthetic_coalesced_truncate_shrink_and_safety(tmp_path: Path):
    orig = tmp_path / "orig.bin"
    mod = tmp_path / "mod.bin"
    # File 1: edited in 2 nearby places (<64B gap) + appended tail
    orig_data = bytearray(os_urandom_det := bytes((i * 37) & 0xFF for i in range(4096)))
    orig.write_bytes(orig_data)

    mod_data = bytearray(orig_data)
    mod_data[100:104] = b"\xaa\xbb\xcc\xdd"
    mod_data[120:128] = b"PATCHED!"
    mod_data.extend(b"\x99" * 1024)  # grew
    mod.write_bytes(mod_data)

    # File 2: append-only (0 diff chunks! only ftruncate removes tail)
    orig2 = tmp_path / "orig2.bin"
    mod2 = tmp_path / "mod2.bin"
    orig2_data = bytes((i * 13) & 0xFF for i in range(2048))
    orig2.write_bytes(orig2_data)
    mod2.write_bytes(orig2_data + b"\xff" * 512)

    # File 3: shrunk mod (orig > mod -> tail preserved in chunk)
    orig3 = tmp_path / "orig3.bin"
    mod3 = tmp_path / "mod3.bin"
    orig3_data = bytes((i * 53) & 0xFF for i in range(3000))
    orig3.write_bytes(orig3_data)
    mod3.write_bytes(orig3_data[:2000])

    ard_file = tmp_path / "rollback.ard1"
    info = at.pack_ard(
        [
            at.ArdInputSpec("/usr/lib/test1.so", orig, mod),
            at.ArdInputSpec("/usr/share/app/test2.uxc", orig2, mod2),
            at.ArdInputSpec("/cp/test3.bin", orig3, mod3),
        ],
        ard_file,
    )
    assert info["files"][0]["chunk_count"] == 1  # Coalesced!
    assert info["files"][1]["chunk_count"] == 0  # Append-only!
    assert info["files"][2]["chunk_count"] == 1

    # Corrupt CRC test
    bad_ard = bytearray(ard_file.read_bytes())
    bad_ard[-1] ^= 0xFF
    with pytest.raises(ValueError, match="CRC"):
        at.parse_ard(bytes(bad_ard))

    # Unsafe path rejection
    with pytest.raises(ValueError):
        at.pack_ard([at.ArdInputSpec("/usr/../etc/passwd", orig, mod)], tmp_path / "bad.ard1")
    with pytest.raises(ValueError):
        at.pack_ard([at.ArdInputSpec("/bin/busybox", orig, mod)], tmp_path / "bad2.ard1")

    # Apply to simulated camera root
    cam_root = tmp_path / "cam"
    (cam_root / "usr/lib").mkdir(parents=True)
    (cam_root / "usr/share/app").mkdir(parents=True)
    (cam_root / "cp").mkdir(parents=True)
    shutil.copyfile(mod, cam_root / "usr/lib/test1.so")
    shutil.copyfile(mod2, cam_root / "usr/share/app/test2.uxc")
    shutil.copyfile(mod3, cam_root / "cp/test3.bin")

    res1 = at.apply_ard_host(ard_file, cam_root)
    assert all(r["status"] == "restored" for r in res1)
    assert _sha256(cam_root / "usr/lib/test1.so") == _sha256(orig)
    assert _sha256(cam_root / "usr/share/app/test2.uxc") == _sha256(orig2)
    assert _sha256(cam_root / "cp/test3.bin") == _sha256(orig3)

    # Idempotent second pass
    res2 = at.apply_ard_host(ard_file, cam_root)
    assert all(r["status"] == "already_restored" for r in res2)


def test_real_145mib_firmware_reverse_delta_stress(tmp_path: Path):
    """Verify Reverse-Delta size & byte-exact restore on real A7C2 2.01 binaries."""
    orig_specs = [
        ("/usr/lib/appFw.so", TARGETS_DIR / "appFw.so"),
        ("/cp/cpapp-b.bin", TARGETS_DIR / "cpapp-b.bin"),
        ("/system/av-cam.bin", TARGETS_DIR / "av-cam.bin"),
        ("/usr/share/app/image_00_32_IPSX.uxc", TARGETS_DIR / "uxc/image_00_32_IPSX.uxc"),
        ("/usr/lib/libmpr.so", TARGETS_DIR / "libmpr.so"),
    ]
    for _, src in orig_specs:
        assert src.exists(), f"Missing extracted target: {src}"

    cam_root = tmp_path / "cam_live"
    mod_dir = tmp_path / "mod_copies"
    mod_dir.mkdir()
    pairs: list[at.ArdInputSpec] = []

    for cam_path, src in orig_specs:
        live_dst = cam_root / cam_path.lstrip("/")
        mod_copy = mod_dir / src.name
        live_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, mod_copy)

        with mod_copy.open("r+b") as f:
            if src.name == "appFw.so":
                # Simulated e_phoff relocation + 0xB8 aspect option table edit + appended 4 KiB PT_LOAD
                f.seek(0x20)
                f.write(b"\x00\x99\x8a\x09\x00\x00\x00\x00")
                f.seek(0x5983618)
                f.write(b"\x12\x34\x56\x78" * 16)
                f.seek(0, 2)
                f.write(b"\xaa" * 4096)
            elif src.name == "cpapp-b.bin":
                # Simulated Thumb hook + 384 B zero-hole payload at VA 0x118000 (off 0x10000)
                f.seek(0x10000)
                f.write(b"\x70\x47" * 192)
                f.seek(0x35E85C)
                f.write(b"\x00\xf0\x10\xb8")
            elif src.name == "av-cam.bin":
                # Simulated aspect size table edit near 0x1f30fc
                f.seek(0x1F3100)
                f.write(b"\x1f\x20\x03\xd5" * 8)
            elif src.name == "image_00_32_IPSX.uxc":
                # Simulated slot table pointers + appended LZ icon payload
                f.seek(0x4000)
                f.write(b"\xde\xad\xbe\xef" * 12)
                f.seek(0, 2)
                f.write(b"\x55" * 1024)
            elif src.name == "libmpr.so":
                # Simulated _get_caminfo trampoline + code in RX->RW 3,700 B zero gap (0x2e4534)
                f.seek(0x275020)
                f.write(b"\x00\x00\x00\x14")
                f.seek(0x2E4534)
                f.write(b"\xc0\x03\x5f\xd6" * 64)

        shutil.copyfile(mod_copy, live_dst)
        pairs.append(at.ArdInputSpec(cam_path, src, mod_copy, entry_flags=at.ARD_ENTRY_REQUIRES_REBOOT))

    ard_path = tmp_path / "rollback_real.ard1"
    pack_info = at.pack_ard(pairs, ard_path)
    assert pack_info["total_bytes"] < 256 * 1024, f"ARD1 bundle too large: {pack_info['total_bytes']}"

    res = at.apply_ard_host(ard_path, cam_root)
    assert [r["status"] for r in res] == ["restored"] * 5

    # Verify byte-exact 100% SHA-256 restore against UNTOUCHED extracted originals
    for cam_path, src in orig_specs:
        live_dst = cam_root / cam_path.lstrip("/")
        assert live_dst.stat().st_size == src.stat().st_size
        assert _sha256(live_dst) == _sha256(src), f"Hash mismatch after rollback: {cam_path}"


def test_pre_linux_reboot_flags_and_parse_ard(tmp_path: Path):
    assert at.PRE_LINUX_REBOOT_TARGETS == frozenset({"/cp/cpapp-b.bin", "/system/av-cam.bin"})
    assert at.default_entry_flags("/usr/lib/appFw.so") == at.ARD_ENTRY_ON_USR
    assert at.default_entry_flags("/cp/cpapp-b.bin") == at.ARD_ENTRY_REQUIRES_REBOOT
    assert at.default_entry_flags("/system/av-cam.bin") == at.ARD_ENTRY_REQUIRES_REBOOT
    assert at.default_entry_flags("/setting/foo.bin") == 0

    pairs = []
    for cam_path, seed in (
        ("/usr/lib/appFw.so", b"AP"),
        ("/cp/cpapp-b.bin", b"CP"),
        ("/system/av-cam.bin", b"AV"),
    ):
        o = tmp_path / (cam_path.replace("/", "_") + ".orig")
        m = tmp_path / (cam_path.replace("/", "_") + ".mod")
        o.write_bytes(seed * 64)
        m.write_bytes(seed.lower() * 64)
        pairs.append(at.ArdInputSpec(cam_path, o, m))

    ard_default = tmp_path / "default.ard1"
    s_def = at.pack_ard(pairs, ard_default)
    assert {f["target_path"]: f["entry_flags"] for f in s_def["files"]} == {
        "/usr/lib/appFw.so": at.ARD_ENTRY_ON_USR,
        "/cp/cpapp-b.bin": 0,
        "/system/av-cam.bin": 0,
    }

    ard_auto = tmp_path / "auto_prelinux.ard1"
    s_auto = at.pack_ard(pairs, ard_auto, auto_reboot_pre_linux=True)
    assert {f["target_path"]: f["entry_flags"] for f in s_auto["files"]} == {
        "/usr/lib/appFw.so": at.ARD_ENTRY_ON_USR,
        "/cp/cpapp-b.bin": at.ARD_ENTRY_REQUIRES_REBOOT,
        "/system/av-cam.bin": at.ARD_ENTRY_REQUIRES_REBOOT,
    }
    parsed = at.parse_ard(ard_auto.read_bytes())
    assert {e["target_path"]: e["entry_flags"] for e in parsed["files"]} == {
        "/usr/lib/appFw.so": at.ARD_ENTRY_ON_USR,
        "/cp/cpapp-b.bin": at.ARD_ENTRY_REQUIRES_REBOOT,
        "/system/av-cam.bin": at.ARD_ENTRY_REQUIRES_REBOOT,
    }


@pytest.fixture(params=["ard", "afd"])
def host_delta(request, tmp_path: Path):
    source = tmp_path / "source"
    goal = tmp_path / "goal"
    package = tmp_path / "bundle"
    root = tmp_path / "scratch"
    targets = [root / "usr/share/example-a", root / "usr/share/example-b"]
    targets[0].parent.mkdir(parents=True)
    source.write_bytes(b"original")
    goal.write_bytes(b"updated")
    for target in targets:
        target.write_bytes(source.read_bytes())
    paths = ["/" + target.relative_to(root).as_posix() for target in targets]
    if request.param == "ard":
        at.pack_ard([at.ArdInputSpec(path, goal, source) for path in paths], package)
        return package, root, targets, at.parse_ard, at.apply_ard_host, at.STRUCT_ARD_FILE
    ac.pack_afd([ac.AfdInputSpec(path, source, goal) for path in paths], package)
    return package, root, targets, ac.parse_afd, ac.apply_afd_host, ac.STRUCT_AFD_FILE


def _update_payload_crc(raw: bytearray) -> bytes:
    struct.pack_into("<I", raw, 28, zlib.crc32(raw[32:]))
    return bytes(raw)


@pytest.mark.parametrize("defect", ["duplicate", "nul", "offset", "short_chunk"])
def test_delta_parsers_reject_noncanonical_entries(host_delta, defect):
    package, _, _, parse, _, entry_header = host_delta
    raw = bytearray(package.read_bytes())
    path_len, chunk_count = struct.unpack_from("<HH", raw, 32)
    start_path = 32 + entry_header.size
    first_chunk = start_path + at.align4(path_len + 1)
    assert chunk_count == 1
    if defect == "duplicate":
        chunk_len = struct.unpack_from("<I", raw, first_chunk + 8)[0]
        second_path = first_chunk + 16 + at.align4(chunk_len) + entry_header.size
        raw[second_path:second_path + path_len] = raw[start_path:start_path + path_len]
    elif defect == "nul":
        raw[start_path + path_len] = 1
    elif defect == "offset":
        struct.pack_into("<Q", raw, first_chunk, 8192)
    else:
        del raw[-3:]
        struct.pack_into("<I", raw, 16, len(raw))
    with pytest.raises(ValueError):
        parse(_update_payload_crc(raw))


@pytest.mark.parametrize("kind", ["directory", "file", "hardlink"])
def test_host_apply_refuses_links_without_writes(host_delta, tmp_path: Path, kind):
    package, root, targets, _, apply, _ = host_delta
    outside = tmp_path / "trusted"
    outside.mkdir()
    for path in targets:
        (outside / path.name).write_bytes(b"original")
    if kind == "directory":
        for path in targets:
            path.unlink()
        targets[0].parent.rmdir()
        targets[0].parent.symlink_to(outside, target_is_directory=True)
    else:
        targets[1].unlink()
        trusted_target = outside / targets[1].name
        if kind == "file":
            targets[1].symlink_to(trusted_target)
        else:
            os.link(trusted_target, targets[1])
    with pytest.raises(ValueError):
        apply(package, root)
    assert all(path.read_bytes() == b"original" for path in targets)
    assert all(path.read_bytes() == b"original" for path in outside.iterdir())


def test_unverified_second_output_leaves_every_target_unchanged(host_delta):
    package, root, targets, _, apply, entry_header = host_delta
    raw = bytearray(package.read_bytes())
    plen, = struct.unpack_from("<H", raw, 32)
    first_chunk = 32 + entry_header.size + at.align4(plen + 1)
    clen, = struct.unpack_from("<I", raw, first_chunk + 8)
    second_entry = first_chunk + 16 + at.align4(clen)
    last_hash = second_entry + entry_header.size - 32
    raw[last_hash] ^= 0x80
    package.write_bytes(_update_payload_crc(raw))
    with pytest.raises(ValueError, match="endpoint"):
        apply(package, root)
    assert all(path.read_bytes() == b"original" for path in targets)
    assert set(targets[0].parent.iterdir()) == set(targets)


def test_bundle_output_cannot_replace_input(tmp_path: Path):
    source = tmp_path / "source"
    goal = tmp_path / "goal"
    source.write_bytes(b"original")
    goal.write_bytes(b"updated")
    with pytest.raises(ValueError):
        at.pack_ard([at.ArdInputSpec("/usr/share/example", goal, source)], source)
    assert source.read_bytes() == b"original"


def test_bundle_output_cannot_replace_unrelated_file(tmp_path: Path):
    source, goal, output = (tmp_path / name for name in ("source", "goal", "output"))
    source.write_bytes(b"original")
    goal.write_bytes(b"updated")
    output.write_bytes(b"unrelated")
    specs = [at.ArdInputSpec("/usr/share/example", goal, source)]
    with pytest.raises(ValueError, match="overwrite"):
        at.pack_ard(specs, output)
    assert output.read_bytes() == b"unrelated"
    output.unlink()
    at.pack_ard(specs, output)
    packed = output.read_bytes()
    at.pack_ard(specs, output)
    assert output.read_bytes() == packed


def test_bundle_publish_uncertainty_preserves_verified_previous_package(tmp_path: Path, monkeypatch):
    import stat

    source, goal, output = (tmp_path / name for name in ("source", "goal", "output"))
    source.write_bytes(b"original")
    goal.write_bytes(b"first version")
    specs = [at.ArdInputSpec("/usr/share/example", goal, source)]
    at.pack_ard(specs, output)
    previous = output.read_bytes()
    goal.write_bytes(b"second version")
    fsync = os.fsync
    directory_syncs = 0

    def fail_after_publish(fd):
        nonlocal directory_syncs
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            directory_syncs += 1
            if directory_syncs == 2:
                raise OSError("simulated directory sync failure")
        return fsync(fd)

    monkeypatch.setattr(at.os, "fsync", fail_after_publish)
    with pytest.raises(RuntimeError, match="durability unknown") as exc:
        at.pack_ard(specs, output)
    backup, = tmp_path.glob(".bundle-previous-*")
    assert backup.read_bytes() == previous
    assert backup.name in str(exc.value)
    assert hashlib.sha256(previous).hexdigest() in str(exc.value)
    assert output.read_bytes() != previous


def test_failed_second_publish_restores_first_target(host_delta, monkeypatch):
    package, root, targets, _, apply, _ = host_delta
    replace = os.replace

    def fail_second_candidate(src, dst, **kwargs):
        if isinstance(src, str) and src.startswith(".bundle-new-") and dst == targets[1].name:
            raise OSError("simulated publish failure")
        return replace(src, dst, **kwargs)

    monkeypatch.setattr(at.os, "replace", fail_second_candidate)
    with pytest.raises(OSError, match="simulated publish failure"):
        apply(package, root)
    assert all(path.read_bytes() == b"original" for path in targets)
    assert set(targets[0].parent.iterdir()) == set(targets)


def test_bmf_rejects_duplicate_output_path(tmp_path: Path):
    source = tmp_path / "overlay"
    source.write_bytes(b"replacement")
    specs = [
        at.BmfInputSpec("first", "/usr/share/example", source),
        at.BmfInputSpec("second", "/usr/share/example", source),
    ]
    output = tmp_path / "overlay.bmf1"
    with pytest.raises(ValueError, match="duplicate"):
        at.pack_bmf(specs, output)
    assert not output.exists()
