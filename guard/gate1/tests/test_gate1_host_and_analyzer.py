"""Offline unit & integration tests for Gate 1 macOS transport, probe orchestrator, and baseline analyzer."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import types
import sys
import zlib

import pytest

GATE1_DIR = Path(__file__).resolve().parent.parent
GUARD_DIR = GATE1_DIR.parent
PHASE1_ROOT = GUARD_DIR.parent
TOOLS_DIR = GATE1_DIR / "tools"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import analyze_live_baseline as alb  # noqa: E402
import gate1_macos_transport as gmt  # noqa: E402
import gate1_readonly_probe as grp  # noqa: E402
import parse_gate1_report as pgr  # noqa: E402


def _build_bk4_record(
    serial_bytes: bytes, *, version: str = "2.01", region: str = "AP2", cookie: int = 1,
) -> bytes:
    """Build a valid single BK4 record compatible with pmca.backup.BackupFile."""
    assert len(serial_bytes) == 4
    num_subsys = 0xE8  # covers subsystem 0x00e7
    subsys_counts = [0] * num_subsys
    subsys_counts[0xE7] = 4  # props 0..3 -> 0x00e70003
    num_props = 4
    data_offset = 0x100 + num_subsys * 6 + num_props * 6

    prop_entries = []
    data_buf = bytearray()
    for idx in range(4):
        if idx == 3:
            off = data_offset + len(data_buf)
            ptr = (len(serial_bytes) << 24) | off
            prop_entries.append(struct.pack("<HI", 0x01, ptr))
            data_buf.extend(serial_bytes)
        else:
            prop_entries.append(struct.pack("<HI", 0x00, 0xFFFFFFFF))

    total_size = data_offset + len(data_buf)
    hdr = bytearray(0x100)
    struct.pack_into(
        "<III4sIIIII",
        hdr,
        0,
        0x4B434253,
        cookie,
        1,
        b"BK4\x00",
        num_subsys,
        num_props,
        data_offset,
        len(data_buf),
        0,
    )
    ver_b = version.encode("latin1")[:0x20]
    reg_b = region.encode("latin1")[:0x20]
    hdr[0x40 : 0x40 + len(ver_b)] = ver_b
    hdr[0xC0 : 0xC0 + len(reg_b)] = reg_b

    sub_tbl = bytearray()
    cursor = 0
    for cnt in subsys_counts:
        sub_tbl.extend(struct.pack("<HI", cnt, cursor))
        cursor += cnt

    buf = bytearray(hdr) + sub_tbl + b"".join(prop_entries) + data_buf
    assert len(buf) == total_size
    checksum = sum(bytearray(buf[:0x20] + buf[0x24:]))
    struct.pack_into("<I", buf, 0x20, checksum)
    return bytes(buf)


def _build_two_bk4_snapshot(serial_bytes: bytes = b"\xde\xad\xbe\xef") -> bytes:
    r0 = _build_bk4_record(serial_bytes, version="2.01", region="AP2")
    r1 = _build_bk4_record(serial_bytes, version="2.01", region="AP2")
    return b"PAD0" + r0 + b"\x00\x00\x00\x00" + r1


def _build_gate1_report_blob(
    nonce: bytes,
    file_hashes: dict[str, tuple[int, int, str]],
    *,
    unlink_rc: int = 0,
    parent_pid: int = 412,
    child_pid: int = 415,
    euid: int = 0,
    flags: int = 0x0F,
    preload_rc: int = -2,
    jbusy_rc: int = -2,
    usr_options: str = "ro,relatime",
) -> bytes:
    assert len(nonce) == 16
    hash_lines = "\n".join(
        f"{path}\t{rc}\t{size}\t{sha}"
        for path, (rc, size, sha) in file_hashes.items()
    ) + "\n"
    tlvs = [
        (0x0001, b"Name:\tim.elf\nUid:\t0\t0\t0\t0\n"),
        (0x0002, b"Linux version 4.9.337-scel+\n"),
        (0x0003, f"/dev/nflasha15 /usr ext2 {usr_options} 0 0\n/dev/nflasha2 /setting vfat rw 0 0\n".encode("ascii")),
        (0x0006, b"nodev\tsysfs\n\text2\n\tvfat\n"),
        (0x000A, b"image_mode=2\nboot_id=*wbi4\n"),
        (0x000B, b"[FILE /proc/udm/upm_bootmode rc=0]\n0\n"),
        (
            0x000C,
            b"[STAT]\n/usr/bin/sen.elf\trc=0\tsize=12000\tmode=0x81ed\n"
            b"/usr/bin/bootin.elf\trc=0\tsize=23960\tmode=0x81ed\n"
            b"/usr/bin/gpioctrl.elf\trc=0\tsize=8000\tmode=0x81ed\n",
        ),
        (0x000D, b"[FILE /setting/mode/dmode rc=-2]\n"),
        (0x000E, b"/usr\t0\t1024\t751980\t59902\t59902\n/setting\t0\t4096\t4096\t2048\t2048\n"),
        (
            0x000F,
            b"/dev/mmca1\t0\t2048\tFAT32\teb5890\t0000\n"
            b"/dev/mmca2\t0\t2048\tEXT2\t0000\tef53\n",
        ),
        (0x0010, hash_lines.encode("utf-8")),
        (0x0011, b"211\tim.elf\n212\tsen.elf\n"),
        (
            0x0012,
            f"etc_ld_so_preload_rc={preload_rc}\ntmp_jbusy_rc={jbusy_rc}\n".encode("ascii"),
        ),
    ]
    payload = bytearray()
    for tlv_type, body in tlvs:
        payload.extend(struct.pack("<HHI", tlv_type, 0, len(body)))
        payload.extend(body)
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    header = struct.pack(
        "<8sIIII16sqiiII",
        b"A7G1R001",
        1,
        64,
        len(payload),
        crc,
        nonce,
        unlink_rc,
        parent_pid,
        child_pid,
        euid,
        flags,
    )
    return header + bytes(payload)


def _expand_uxc_with_custom_slots(raw: bytes, labels: dict[int, str]) -> bytes:
    """Append custom labels at 0x0200AB2C..0x0200AB31 (2026-11-10 A7C2Tools layout)."""
    parsed = alb.parse_uxc_string_table(raw)
    assert parsed["count"] == 2860
    old_base = parsed["data_base"]
    new_count = 2866
    buf = bytearray(raw)
    buf[old_base:old_base] = b"\xff\xff" * 6
    struct.pack_into("<I", buf, 12, new_count | (new_count << 12))
    new_base = (16 + 2 * new_count + 3) & ~3
    for rid, text in labels.items():
        slot = (rid & 0xFFFFFF) - 0xA000
        ptr = (len(buf) - new_base) // 4
        struct.pack_into("<H", buf, 16 + 2 * slot, ptr)
        buf.extend(struct.pack("<I", 0x1E000000 | (rid & 0xFFFFFF)) + text.encode("utf-8") + b"\x00")
        buf.extend(b"\x00" * ((-len(buf)) % 4))
    return bytes(buf)


def _occupy_native_uxc_slot(raw: bytes, rid: int, text: str) -> bytes:
    parsed = alb.parse_uxc_string_table(raw)
    slot = (rid & 0xFFFFFF) - 0xA000
    assert rid in parsed["free_ids"]
    buf = bytearray(raw)
    ptr = (len(buf) - parsed["data_base"]) // 4
    struct.pack_into("<H", buf, 16 + 2 * slot, ptr)
    buf.extend(struct.pack("<I", 0x1E000000 | (rid & 0xFFFFFF)) + text.encode("utf-8") + b"\x00")
    buf.extend(b"\x00" * ((-len(buf)) % 4))
    return bytes(buf)


class _FakeJiritsuChannel:
    """Simulates low-level Senser Jiritsu cmd 15/16/17/18 packets for transport unit tests."""

    def __init__(self, fs: dict[str, bytes]):
        self.fs = fs
        self.selected: str | None = None
        self.commands: list[tuple[int, bytes]] = []
        self.force_status: int | None = None

    def sendSenserPacket(self, pFunc: int, data: bytes):
        assert pFunc == 0x40
        cat, cmd = struct.unpack_from("<HH", data, 0)
        assert cat == 0x1001
        body = data[4:]
        self.commands.append((cmd, body))
        if self.force_status is not None:
            return 0, struct.pack("<I", self.force_status)

        if cmd == 15:
            path = body[1:-1].decode("ascii")
            self.selected = path
            return 0, struct.pack("<I", 0)
        if cmd == 17:
            assert self.selected is not None
            norm = self.selected.removeprefix("/tmp/jiritsu/../..")
            if norm not in self.fs:
                return 0, struct.pack("<I", gmt.JIRITSU_ERR_NOT_FOUND)
            return 0, struct.pack("<I", 0) + self.fs[norm]
        if cmd == 16:
            assert self.selected is not None
            norm = self.selected.removeprefix("/tmp/jiritsu/../..")
            self.fs[norm] = body[3:]
            return 0, struct.pack("<I", 0)
        if cmd == 18:
            assert self.selected is not None
            norm = self.selected.removeprefix("/tmp/jiritsu/../..")
            if norm not in self.fs:
                return 0, struct.pack("<I", gmt.JIRITSU_ERR_NOT_FOUND)
            del self.fs[norm]
            return 0, struct.pack("<I", 0)
        raise AssertionError(f"Unexpected Jiritsu cmd {cmd}")


class _FakeCamera:
    def __init__(self):
        self.cp_units = {
            0x02A40001: b"U1" * 4096,
            0x02A4000D: b"UD" * 14336,
        }

    def getBackupPresetData(self, preset: bool) -> bytes:
        return _build_two_bk4_snapshot()

    def _sendAdjustControlPacket(self, block: int, code: int, data: bytes) -> bytes:
        assert (block, code) == (0x603, 0x40)
        key, one = struct.unpack("<II", data)
        assert one == 1
        return self.cp_units[key]


class StatefulMockSession:
    """Full stateful mock of Gate1ReadOnlySession for end-to-end Phase A->B->C testing."""

    def __init__(
        self,
        *,
        files: dict[str, bytes],
        probe_report_hashes: dict[str, tuple[int, int, str]],
        serial_bytes: bytes = b"\xde\xad\xbe\xef",
        report_delay_polls: int = 1,
        simulate_self_unlink: bool = True,
        report_override: dict | None = None,
    ):
        self.files = dict(files)
        self.probe_report_hashes = dict(probe_report_hashes)
        self.serial_bytes = serial_bytes
        self.report_delay_polls = report_delay_polls
        self.simulate_self_unlink = simulate_self_unlink
        self.report_override = report_override or {}
        self.staged_bytes_total = 0
        self.healthy = True
        self.staged_history: list[tuple[str, int]] = []
        self.deleted_history: list[str] = []
        self.read_counts: dict[str, int] = {}
        self._report_polls = 0
        self._pending_report: bytes | None = None

    def get_backup_preset(self, preset: bool = True) -> bytes:
        return _build_two_bk4_snapshot(self.serial_bytes)

    def cp_read(self, key: int) -> bytes:
        if key not in gmt.CP_READ_ALLOWLIST:
            raise ValueError(f"Disallowed CP key: 0x{key:08x}")
        return bytes([key & 0xFF]) * (8192 if key == 0x02A40001 else 28672)

    def read_path(
        self, camera_path: str, missing: bool = False, *, deadline: float | None = None,
    ) -> bytes | None:
        gmt.validate_camera_read_path(camera_path)
        self.read_counts[camera_path] = self.read_counts.get(camera_path, 0) + 1
        if camera_path == "/tmp/jiritsu/a7c2_gate1.report" and self._pending_report is not None:
            self._report_polls += 1
            if self._report_polls > self.report_delay_polls:
                self.files[camera_path] = self._pending_report
                self._pending_report = None
        if camera_path not in self.files:
            if missing:
                return None
            raise RuntimeError(f"Simulated missing file: {camera_path}")
        return self.files[camera_path]

    def stage_gate1_temp(self, name: str, data: bytes) -> None:
        if name not in gmt.GATE1_TEMP_ALLOWLIST:
            raise ValueError(name)
        if self.staged_bytes_total + len(data) > gmt.MAX_STAGE_BUDGET_BYTES:
            raise RuntimeError("Staging budget exceeded")
        if self.read_path("/etc/ld.so.preload", missing=True) is not None:
            raise RuntimeError("preload exists")
        if self.read_path("/tmp/jbusy", missing=True) is not None:
            raise RuntimeError("jbusy exists")
        target = f"/tmp/jiritsu/{name}"
        if self.read_path(target, missing=True) is not None:
            raise RuntimeError("target exists")

        self.staged_bytes_total += len(data)
        self.staged_history.append((name, len(data)))
        self.files[target] = data

        if name == "libJit.so":
            nonce = self.files["/tmp/jiritsu/a7c2_gate1.nonce"]
            if self.simulate_self_unlink:
                del self.files[target]
            self._report_polls = 0
            self._pending_report = _build_gate1_report_blob(
                nonce,
                self.probe_report_hashes,
                **self.report_override,
            )

    def delete_gate1_temp(self, name: str) -> None:
        if name not in gmt.GATE1_TEMP_ALLOWLIST:
            raise ValueError(name)
        target = f"/tmp/jiritsu/{name}"
        self.deleted_history.append(name)
        self.files.pop(target, None)


# ---------------------------------------------------------------------------
# 1. Transport safety invariants & pure-offline isolation
# ---------------------------------------------------------------------------


def test_transport_read_only_surface_and_no_usb_on_import():
    assert gmt.CAMERA_WRITE_ENABLED is False
    assert "usb" not in sys.modules
    forbidden = (
        "cp_write",
        "ap_write",
        "write_file",
        "writeBackup",
        "saveBackup",
        "setBackupPresetData",
        "writeMemory",
    )
    for name in forbidden:
        assert not hasattr(gmt, name)
        assert not hasattr(gmt.Gate1ReadOnlySession, name)
    assert gmt.SonySenserDevice.END_PACKET_MS == 1000


def test_bk4_identity_never_leaks_raw_serial():
    secret_serial = b"\xca\xfe\xba\xbe"
    snap = _build_two_bk4_snapshot(secret_serial)

    ident = gmt.parse_bk4_identity(snap)
    expected_sha = hashlib.sha256(secret_serial.hex().encode("ascii")).hexdigest()
    assert ident["model"] == "ILCE-7CM2"
    assert ident["serial_sha256"] == expected_sha
    assert ident["bk4_count"] == 2
    assert "cafebabe" not in json.dumps(ident).lower()

    # Reject single BK4 or corrupted checksum
    with pytest.raises(ValueError, match="两份"):
        gmt.parse_bk4_identity(snap[: len(snap) // 2])
    bad = bytearray(snap)
    bad[0x40] ^= 0xFF
    with pytest.raises(ValueError, match="两份"):
        gmt.parse_bk4_identity(bytes(bad))


def test_bk4_identity_ignores_nonidentity_replica_differences():
    serial = b"ID01"
    first = _build_bk4_record(serial, cookie=1)
    second = _build_bk4_record(serial, cookie=2)
    assert first != second
    ident = gmt.parse_bk4_identity(first + second)
    assert ident["bk4_count"] == 2
    assert ident["serial_sha256"] == hashlib.sha256(serial.hex().encode("ascii")).hexdigest()
    assert (ident["version"], ident["region"]) == ("2.01", "AP2")


@pytest.mark.parametrize(
    ("serial", "version", "region"),
    [(b"ID02", "2.01", "AP2"), (b"ID01", "2.99", "AP2"), (b"ID01", "2.01", "ZZ9")],
    ids=["serial", "version", "region"],
)
def test_bk4_identity_rejects_replica_conflicts_without_disclosing_values(serial, version, region):
    first = _build_bk4_record(b"ID01")
    second = _build_bk4_record(serial, version=version, region=region)
    with pytest.raises(ValueError, match="两份 BK4 的机身身份字段不一致") as conflict:
        gmt.parse_bk4_identity(first + second)
    message = str(conflict.value)
    for identifier in ("ID01", "ID02", b"ID01".hex(), b"ID02".hex(), "2.01", "2.99", "AP2", "ZZ9"):
        assert identifier not in message


def test_transport_allowlists_prechecks_and_budget_enforcement():
    fs = {"/cp/cpapp-b.bin": b"CPDATA", "/setting/Backup.bin": b"BKDATA"}
    ch = _FakeJiritsuChannel(fs)
    cam = _FakeCamera()
    sess = gmt.Gate1ReadOnlySession(_test_channel=ch, _test_camera=cam)

    # Path validation + traversal block
    assert sess.read_path("/cp/cpapp-b.bin") == b"CPDATA"
    assert ch.commands[0][1] == b"\x00/tmp/jiritsu/../../cp/cpapp-b.bin\x00"
    assert sess.read_path("/setting/mode/dmode", missing=True) is None

    for bad_path in (
        "cp/cpapp-b.bin",
        "/tmp/jiritsu/../../etc/passwd",
        "/foo/../bar",
        "/cp/bad\x00path",
        "/cp/",
    ):
        with pytest.raises(ValueError):
            sess.read_path(bad_path, missing=True)

    # Non-0x10000006 Jiritsu error stops loudly even when missing=True
    ch.force_status = 0x10000009
    with pytest.raises(RuntimeError, match="0x10000009"):
        sess.read_path("/setting/mode/dmode", missing=True)
    ch.force_status = None
    sess.healthy = True

    # CP read allowlist
    assert len(sess.cp_read(0x02A40001)) == 8192
    assert len(sess.cp_read(0x02A4000D)) == 28672
    with pytest.raises(ValueError):
        sess.cp_read(0x02CF1287)

    # Disallowed temp name
    with pytest.raises(ValueError):
        sess.stage_gate1_temp("evil.so", b"123")
    with pytest.raises(ValueError):
        sess.delete_gate1_temp("evil.so")

    # Precheck: /etc/ld.so.preload present -> abort
    fs["/etc/ld.so.preload"] = b"/tmp/bad.so\n"
    with pytest.raises(RuntimeError, match="ld.so.preload"):
        sess.stage_gate1_temp("a7c2_gate1.nonce", b"0123456789abcdef")
    del fs["/etc/ld.so.preload"]

    # Precheck: /tmp/jbusy present -> abort
    fs["/tmp/jbusy"] = b"1"
    with pytest.raises(RuntimeError, match="jbusy"):
        sess.stage_gate1_temp("a7c2_gate1.nonce", b"0123456789abcdef")
    del fs["/tmp/jbusy"]

    # Precheck: target temp already exists -> abort
    fs["/tmp/jiritsu/a7c2_gate1.nonce"] = b"stale"
    with pytest.raises(RuntimeError, match="已存在"):
        sess.stage_gate1_temp("a7c2_gate1.nonce", b"0123456789abcdef")
    del fs["/tmp/jiritsu/a7c2_gate1.nonce"]

    # Staging budget cap <= 65536 B
    sess.stage_gate1_temp("a7c2_gate1.tmp", b"A" * 40000)
    assert sess.staged_bytes_total == 40000
    with pytest.raises(RuntimeError, match="预算超限"):
        sess.stage_gate1_temp("libJit.so", b"B" * 26000)


# ---------------------------------------------------------------------------
# 2. Dry-run & CLI guardrails
# ---------------------------------------------------------------------------


def test_dry_run_offline_and_zero_usb_imports(capsys):
    rc = grp.main(["--dry-run"])
    assert rc == 0
    assert "usb" not in sys.modules
    out = capsys.readouterr().out
    assert "CAMERA_WRITE_ENABLED = False" in out
    assert "68 files" in out
    assert "65536 B" in out
    assert "gate1_probe.so" in out
    assert "exists=True" in out
    assert "size=16912 B" in out


def test_live_cli_guardrails_reject_before_usb(tmp_path, monkeypatch):
    def _must_not_open_usb(*args, **kwargs):
        raise AssertionError("USB session should never be opened when guardrails fail")

    monkeypatch.setattr(grp, "Gate1ReadOnlySession", _must_not_open_usb)

    empty_out = tmp_path / "empty_out"
    empty_out.mkdir()
    non_empty = tmp_path / "non_empty"
    non_empty.mkdir()
    (non_empty / "keep.txt").write_text("old")

    # Missing battery confirmation
    with pytest.raises(ValueError, match="confirm-battery-over-50"):
        grp.main(["--live", "--confirm-firmware", "2.01", "--output-dir", str(empty_out)])

    # Wrong firmware version
    with pytest.raises(ValueError, match="2.01"):
        grp.main(["--live", "--confirm-battery-over-50", "--confirm-firmware", "2.00", "--output-dir", str(empty_out)])

    # Non-empty output dir
    with pytest.raises(ValueError, match="为空"):
        grp.main(["--live", "--confirm-battery-over-50", "--confirm-firmware", "2.01", "--output-dir", str(non_empty)])

    # Overlapping second backup dir (equal, child, non-empty)
    with pytest.raises(ValueError, match="独立"):
        grp.main([
            "--live", "--confirm-battery-over-50", "--confirm-firmware", "2.01",
            "--output-dir", str(empty_out), "--second-backup-dir", str(empty_out),
        ])
    child = empty_out / "sub"
    with pytest.raises(ValueError, match="独立"):
        grp.main([
            "--live", "--confirm-battery-over-50", "--confirm-firmware", "2.01",
            "--output-dir", str(empty_out), "--second-backup-dir", str(child),
        ])
    with pytest.raises(ValueError, match="为空"):
        grp.main([
            "--live", "--confirm-battery-over-50", "--confirm-firmware", "2.01",
            "--output-dir", str(empty_out), "--second-backup-dir", str(non_empty),
        ])

    # Missing probe so fails before USB unless --skip-jit-probe
    with pytest.raises(FileNotFoundError):
        grp.main([
            "--live", "--confirm-battery-over-50", "--confirm-firmware", "2.01",
            "--output-dir", str(empty_out), "--probe-so", str(tmp_path / "missing.so"),
        ])


# ---------------------------------------------------------------------------
# 3. Official 68-file & cpapp-b.bin analyzer + synthetic 2026-11-10 diffs
# ---------------------------------------------------------------------------


def test_real_official_68_uxc_and_cpapp_caves():
    report = alb.analyze_official_only(min_run=6)
    uxc = report["uxc_bank5"]
    assert uxc["file_count"] == 68
    assert uxc["min_count"] == 2860
    assert uxc["max_count"] == 2860
    assert uxc["common_free_count"] == 326
    runs = uxc["contiguous_runs"]
    assert len(runs) == 4
    assert [(r["start_hex"], r["end_hex"], r["len"]) for r in runs] == [
        ("0x200a397", "0x200a39c", 6),
        ("0x200a3e6", "0x200a3f0", 11),
        ("0x200a4a2", "0x200a4aa", 9),
        ("0x200a5d4", "0x200a5da", 7),
    ]
    caves = report["cpapp"]["caves"]
    assert caves["cave1"]["total_bytes"] == 127599
    assert caves["cave1"]["official_all_zero"] is True
    assert caves["cave2"]["total_bytes"] == 262145
    assert caves["cave2"]["official_all_zero"] is True


def test_synthetic_2026_11_10_diffs_cpapp_and_68_uxcs(tmp_path):
    official_cp = alb.OFFICIAL_CP_PATH.read_bytes()
    mod_cp = bytearray(official_cp)
    # Outside caves: 26 bytes at 0x138832 (FL23 style)
    mod_cp[0x138832 : 0x138832 + 26] = b"\xaa" * 26
    # Overlapping Cave 1: 64 bytes at 0x1000
    mod_cp[0x1000 : 0x1000 + 64] = b"\x55" * 64
    # Overlapping Cave 2: 3872 bytes at 0x1100b80 (A7C2Tools/FL23 payload)
    mod_cp[0x1100B80 : 0x1100B80 + 3872] = b"\x77" * 3872

    live_cp_path = tmp_path / "cpapp-b.bin"
    live_cp_path.write_bytes(mod_cp)

    official_uxcs = alb.load_official_bank5_uxcs()
    live_uxc_dir = tmp_path / "uxc"
    live_uxc_dir.mkdir()
    custom_labels = {
        0x0200AB2C: "M Smooth",
        0x0200AB2D: "ST+",
        0x0200AB2E: "Kodak 2383",
        0x0200AB2F: "FL2",
        0x0200AB30: "Polaroid",
        0x0200AB31: "FL3",
    }
    for name, raw in official_uxcs.items():
        updated = _expand_uxc_with_custom_slots(raw, custom_labels)
        if name in ("string_english_horizontal.uxc", "string_english_vertical.uxc"):
            updated = _occupy_native_uxc_slot(updated, 0x0200A397, "OccupiedTest")
        (live_uxc_dir / name).write_bytes(updated)

    result = alb.analyze_live_baseline(live_cp_path, live_uxc_dir)
    cp_info = result["cpapp"]
    assert cp_info["matches_official"] is False
    assert cp_info["diff_range_count"] == 3
    assert cp_info["total_diff_bytes"] == 26 + 64 + 3872

    r_cave1, r_out, r_cave2 = cp_info["diff_ranges"]
    assert (r_cave1["file_offset"], r_cave1["va_offset"], r_cave1["length"]) == (0x1000, 0x109000, 64)
    assert r_cave1["overlaps_cave1"] is True and r_cave1["overlaps_cave2"] is False
    assert (r_out["file_offset"], r_out["va_offset"], r_out["length"]) == (0x138832, 0x240832, 26)
    assert r_out["overlaps_cave1"] is False and r_out["overlaps_cave2"] is False
    assert (r_cave2["file_offset"], r_cave2["va_offset"], r_cave2["length"]) == (0x1100B80, 0x1208B80, 3872)
    assert r_cave2["overlaps_cave1"] is False and r_cave2["overlaps_cave2"] is True

    assert cp_info["caves"]["cave1"]["untouched"] is False
    assert cp_info["caves"]["cave1"]["modified_bytes"] == 64
    assert cp_info["caves"]["cave2"]["modified_bytes"] == 3872
    assert cp_info["caves"]["cave2"]["largest_clean_bytes"] == 0x1140B80 - (0x1100B80 + 3872)

    uxc_info = result["uxc_bank5"]
    assert uxc_info["file_count"] == 68
    assert uxc_info["min_count"] == 2866
    assert uxc_info["common_free_count"] == 325  # 0x0200A397 occupied in en_h/en_v
    assert len(uxc_info["contiguous_runs"]) == 3  # 0x0200A397..9C shrunk to 5 (< 6)
    dv = uxc_info["diff_vs_official"]
    assert dv["modified_file_count"] == 68
    assert dv["newly_occupied_native_ids"] == ["0x200a397"]
    assert dv["appended_ids"] == [hex(x) for x in range(0x0200AB2C, 0x0200AB32)]


# ---------------------------------------------------------------------------
# 4. End-to-end Gate 1 Phase A -> B -> C with StatefulMockSession
# ---------------------------------------------------------------------------


def test_end_to_end_gate1_session_and_auto_pull_modified_large_binary(tmp_path):
    official_uxcs = alb.load_official_bank5_uxcs()
    official_cp = alb.OFFICIAL_CP_PATH.read_bytes()
    mod_cp = bytearray(official_cp)
    mod_cp[0x138832 : 0x138832 + 12] = b"20261110MOD!"
    live_cp = bytes(mod_cp)

    # Extract real bootin.elf bytes from nflasha15
    Ext2Reader = alb._import_ext2_reader()
    with Ext2Reader(alb.NFLASHA15_PATH) as ext15:
        w15 = ext15.walk()
        bootin_bytes = ext15.read_file_bytes(ext15.read_inode(w15["/bin/bootin.elf"]["ino"]))

    modified_appfw = b"\x7fELFMODIFIED_LIVE_APPFW_20261110" * 16
    files = {
        "/setting/Backup.bin": b"LIVE_BACKUP_BIN",
        "/setting/development.txt": b"",
        # /setting/mode/dmode intentionally omitted -> missing tolerated
        "/cp/cpapp-b.bin": live_cp,
        "/usr/bin/bootin.elf": bootin_bytes,
        "/usr/lib/appFw.so": modified_appfw,
    }
    for name, raw in official_uxcs.items():
        files[f"/usr/share/app/{name}"] = _expand_uxc_with_custom_slots(
            raw, {0x0200AB2C: "M Smooth", 0x0200AB2D: "Polaroid"}
        )

    probe_hashes = {
        "/usr/bin/bootin.elf": (0, len(bootin_bytes), hashlib.sha256(bootin_bytes).hexdigest()),
        "/cp/cpapp-b.bin": (0, len(live_cp), hashlib.sha256(live_cp).hexdigest()),
        # appFw.so differs from official -> must trigger automatic pull!
        "/usr/lib/appFw.so": (0, len(modified_appfw), hashlib.sha256(modified_appfw).hexdigest()),
        # Other 3 match official -> must NOT be pulled!
        "/usr/lib/libmpr.so": (
            0,
            grp.OFFICIAL_201_FILES["/usr/lib/libmpr.so"]["size"],
            grp.OFFICIAL_201_FILES["/usr/lib/libmpr.so"]["sha256"],
        ),
        "/system/av-cam.bin": (
            0,
            grp.OFFICIAL_201_FILES["/system/av-cam.bin"]["size"],
            grp.OFFICIAL_201_FILES["/system/av-cam.bin"]["sha256"],
        ),
        "/usr/share/app/image_00_32_IPSX.uxc": (
            0,
            grp.OFFICIAL_201_FILES["/usr/share/app/image_00_32_IPSX.uxc"]["size"],
            grp.OFFICIAL_201_FILES["/usr/share/app/image_00_32_IPSX.uxc"]["sha256"],
        ),
    }

    secret_serial = b"\x12\x34\x56\x78"
    sess = StatefulMockSession(
        files=files,
        probe_report_hashes=probe_hashes,
        serial_bytes=secret_serial,
        report_delay_polls=1,
    )

    out_dir = tmp_path / "gate1_out"
    second_dir = tmp_path / "gate1_second"
    manifest = grp.run_gate1_session(
        sess,
        out_dir,
        second_backup_dir=second_dir,
        poll_timeout=2.0,
        poll_interval=0.01,
    )

    expected_serial_sha = hashlib.sha256(secret_serial.hex().encode("ascii")).hexdigest()
    assert manifest["camera_write_enabled"] is False
    assert manifest["identity"]["serial_sha256"] == expected_serial_sha
    assert manifest["phase_a_backups"]["uxc_count"] == 68
    assert manifest["phase_b_probe"]["skipped"] is False
    assert manifest["phase_b_probe"]["staged_bytes_total"] == 16 + grp.DEFAULT_PROBE_SO.stat().st_size
    assert set(manifest["phase_b_probe"]["large_binaries_pulled"]) == {"/usr/lib/appFw.so"}
    assert (out_dir / "original/appFw.so").read_bytes() == modified_appfw
    assert (second_dir / "appFw.so").read_bytes() == modified_appfw
    assert not (out_dir / "original/libmpr.so").exists()

    # Verify dual backup byte match for cpapp-b.bin and all 68 UXCs
    assert (out_dir / "original/cpapp-b.bin").read_bytes() == live_cp
    assert (second_dir / "cpapp-b.bin").read_bytes() == live_cp
    assert len(list((out_dir / "original/uxc").glob("string_*.uxc"))) == 68
    assert len(list((second_dir / "uxc").glob("string_*.uxc"))) == 68

    # Verify cleanup left zero temporary files on camera
    for name in grp.TEMP_CLEANUP_ORDER:
        assert f"/tmp/jiritsu/{name}" not in sess.files

    # Verify no raw serial leaked to manifest or Markdown report
    manifest_raw = (out_dir / "gate1_manifest.json").read_text(encoding="utf-8")
    md_raw = (out_dir / "GATE1_PROBE_REPORT.md").read_text(encoding="utf-8")
    assert "12345678" not in manifest_raw
    assert "12345678" not in md_raw
    assert expected_serial_sha in manifest_raw
    assert "Q1 (`PASS_EXT2_READY`)" in md_raw
    assert "Phase C Baseline Diff vs Official 2.01" in md_raw


def test_skip_jit_probe_stages_zero_bytes_and_cleanup_on_failure(tmp_path):
    official_uxcs = alb.load_official_bank5_uxcs()
    official_cp = alb.OFFICIAL_CP_PATH.read_bytes()
    Ext2Reader = alb._import_ext2_reader()
    with Ext2Reader(alb.NFLASHA15_PATH) as ext15:
        w15 = ext15.walk()
        bootin_bytes = ext15.read_file_bytes(ext15.read_inode(w15["/bin/bootin.elf"]["ino"]))

    base_files = {
        "/setting/Backup.bin": b"BK",
        "/cp/cpapp-b.bin": official_cp,
        "/usr/bin/bootin.elf": bootin_bytes,
    }
    for name, raw in official_uxcs.items():
        base_files[f"/usr/share/app/{name}"] = raw

    # 1. --skip-jit-probe stages 0 bytes
    sess_skip = StatefulMockSession(files=base_files, probe_report_hashes={})
    out_skip = tmp_path / "out_skip"
    manifest = grp.run_gate1_session(sess_skip, out_skip, skip_jit_probe=True)
    assert manifest["phase_b_probe"]["skipped"] is True
    assert manifest["phase_b_probe"]["staged_bytes_total"] == 0
    assert sess_skip.staged_history == []
    assert manifest["phase_c_baseline_diff"]["summary"]["cpapp_matches_official"] is True

    # 2. Failed self-unlink triggers exception AND still cleans up nonce in finally
    sess_fail = StatefulMockSession(
        files=base_files,
        probe_report_hashes={},
        simulate_self_unlink=False,
    )
    out_fail = tmp_path / "out_fail"
    with pytest.raises(RuntimeError, match="未执行自毁"):
        grp.run_gate1_session(sess_fail, out_fail, poll_timeout=0.5, poll_interval=0.01)
    assert "/tmp/jiritsu/a7c2_gate1.nonce" not in sess_fail.files
    assert "/tmp/jiritsu/libJit.so" not in sess_fail.files

    # 3. cleanup_gate1_temps cleans leftover artifacts cleanly
    sess_dirty = StatefulMockSession(
        files={
            **base_files,
            "/tmp/jiritsu/a7c2_gate1.nonce": b"1234",
            "/tmp/jiritsu/a7c2_gate1.report": b"stale",
        },
        probe_report_hashes={},
    )
    cstat = grp.cleanup_gate1_temps(sess_dirty)
    assert cstat["a7c2_gate1.nonce"] == "deleted_and_verified_absent"
    assert cstat["a7c2_gate1.report"] == "deleted_and_verified_absent"
    assert cstat["a7c2_gate1.tmp"] == "absent"
    assert cstat["libJit.so"] == "absent"


def test_sony_senser_device_end_packet_1000ms_and_official_manifest_match(monkeypatch):
    # 1. Verify SonySenserDevice handles 512-byte boundary _end_packet timeout cleanly
    payload = b"X" * 512
    resp_hdr = struct.pack("<IHHBBBB", len(payload), 0x40, 1, 0, 0, 0, 0)
    calls = []

    try:
        import usb.core as _usb_core
    except ImportError:
        _usb_core = None

    class GenericUsbException(Exception):
        pass

    class _FakeDriver:
        def reset(self):
            pass

        def getId(self):
            return (0x054C, 0x0336)

        def write(self, data):
            calls.append(("write", len(data)))

        def read(self, length, timeout=None):
            calls.append(("read", length, timeout))
            if length == 12:
                return resp_hdr
            if length == 512 and timeout == 1000:
                if _usb_core is not None:
                    try:
                        raise _usb_core.USBTimeoutError("no zero-length end packet")
                    except _usb_core.USBTimeoutError as exc:
                        raise GenericUsbException("usb timeout") from exc
                try:
                    raise TimeoutError("no zero-length end packet")
                except TimeoutError as exc:
                    raise GenericUsbException("timeout") from exc
            return payload

    dev = gmt.SonySenserDevice(_FakeDriver())
    assert dev.END_PACKET_MS == 1000
    resp, out = dev.sendSenserPacket(0x40, b"\x01\x02\x03\x04")
    assert resp == 0
    assert out == payload
    assert ("read", 512, 1000) in calls

    if _usb_core is not None:
        class _BudgetTimeoutDriver(_FakeDriver):
            def read(self, length, timeout=None):
                if length == 512 and timeout == 1000:
                    try:
                        raise TimeoutError("overall budget exhausted")
                    except TimeoutError as exc:
                        raise GenericUsbException("budget timeout") from exc
                return super().read(length, timeout=timeout)

        dev_budget = gmt.SonySenserDevice(_BudgetTimeoutDriver())
        with pytest.raises(GenericUsbException, match="budget timeout"):
            dev_budget.sendSenserPacket(0x40, b"\x01\x02\x03\x04")

    # 1b. Verify Bounded.reset() only refreshes deadline and never calls _inner.reset()
    inner_resets = []

    class _FakeInnerBackend:
        def __init__(self, device):
            self.dev = device

        def reset(self):
            inner_resets.append(True)

    for name in ("pmca", "pmca.usb", "pmca.usb.driver", "pmca.usb.driver.generic"):
        module = types.ModuleType(name)
        module.__path__ = []
        monkeypatch.setitem(sys.modules, name, module)
    pmca_libusb = types.ModuleType("pmca.usb.driver.generic.libusb")
    pmca_libusb.UsbBackend = _FakeInnerBackend
    monkeypatch.setitem(sys.modules, pmca_libusb.__name__, pmca_libusb)
    monkeypatch.delenv("A7C2_PMCA_PATH", raising=False)
    bounded = gmt.Bounded(object(), budget=42.0)
    first_deadline = bounded.deadline
    bounded.deadline = 0.0
    bounded.reset()
    assert bounded.deadline > first_deadline - 5.0
    assert inner_resets == []

    # 2. Cross-verify baked-in OFFICIAL_201_FILES against targets_manifest.json & nflasha15
    manifest = json.loads((PHASE1_ROOT / "reports/targets_manifest.json").read_text(encoding="utf-8"))
    assert grp.OFFICIAL_201_FILES["/cp/cpapp-b.bin"]["size"] == manifest["targets"]["cpapp-b.bin"]["bytes"]
    assert grp.OFFICIAL_201_FILES["/cp/cpapp-b.bin"]["sha256"] == manifest["targets"]["cpapp-b.bin"]["sha256"]
    assert grp.OFFICIAL_201_FILES["/usr/lib/appFw.so"]["size"] == manifest["targets"]["appFw.so"]["bytes"]
    assert grp.OFFICIAL_201_FILES["/usr/lib/appFw.so"]["sha256"] == manifest["targets"]["appFw.so"]["sha256"]
    assert grp.OFFICIAL_201_FILES["/system/av-cam.bin"]["size"] == manifest["targets"]["av-cam.bin"]["bytes"]
    assert grp.OFFICIAL_201_FILES["/system/av-cam.bin"]["sha256"] == manifest["targets"]["av-cam.bin"]["sha256"]
    assert grp.OFFICIAL_201_FILES["/usr/lib/libmpr.so"]["size"] == manifest["targets"]["libmpr.so"]["bytes"]
    assert grp.OFFICIAL_201_FILES["/usr/lib/libmpr.so"]["sha256"] == manifest["targets"]["libmpr.so"]["sha256"]
    uxc_img = next(x for x in manifest["targets"]["uxc_extracted"] if x["guest_path"] == "/share/app/image_00_32_IPSX.uxc")
    assert grp.OFFICIAL_201_FILES["/usr/share/app/image_00_32_IPSX.uxc"]["size"] == uxc_img["bytes"]
    assert grp.OFFICIAL_201_FILES["/usr/share/app/image_00_32_IPSX.uxc"]["sha256"] == uxc_img["sha256"]

    Ext2Reader = alb._import_ext2_reader()
    with Ext2Reader(alb.NFLASHA15_PATH) as ext15:
        w15 = ext15.walk()
        bootin_raw = ext15.read_file_bytes(ext15.read_inode(w15["/bin/bootin.elf"]["ino"]))
    assert grp.OFFICIAL_201_FILES["/usr/bin/bootin.elf"]["size"] == len(bootin_raw)
    assert grp.OFFICIAL_201_FILES["/usr/bin/bootin.elf"]["sha256"] == hashlib.sha256(bootin_raw).hexdigest()


def test_macos_unmount_camera_mocked_and_analyzer_live_cli(tmp_path, monkeypatch, capsys):
    import plistlib
    import subprocess

    ioreg_tree = [
        {
            "IOObjectClass": "IOUSBHostDevice",
            "idVendor": 0x054C,
            "idProduct": 0x0E8A,
            "IORegistryEntryID": 0x12345678,
            "IORegistryEntryChildren": [
                {"IOObjectClass": "IOMedia", "BSD Name": "disk4"},
                {"IOObjectClass": "IOMedia", "BSD Name": "disk4s1"},
            ],
        }
    ]
    unmounted = False

    def _fake_run(cmd, capture_output=True, text=False, timeout=30):
        nonlocal unmounted
        if cmd[:2] == ("/usr/sbin/ioreg", "-p"):
            return subprocess.CompletedProcess(cmd, 0, stdout=plistlib.dumps(ioreg_tree), stderr=b"")
        if cmd[:3] == ("/usr/sbin/diskutil", "info", "-plist"):
            disk = cmd[3].removeprefix("/dev/")
            info = {
                "DeviceIdentifier": disk,
                "Internal": False,
                "BusProtocol": "USB",
                "WholeDisk": disk == "disk4",
                "ParentWholeDisk": "disk4",
                "MountPoint": "" if (unmounted or disk == "disk4") else "/Volumes/PMHOME",
            }
            return subprocess.CompletedProcess(cmd, 0, stdout=plistlib.dumps(info), stderr=b"")
        if cmd[:2] == ["/usr/sbin/diskutil", "unmountDisk"]:
            assert "force" not in cmd
            unmounted = True
            return subprocess.CompletedProcess(cmd, 0, stdout="Unmount of all volumes on disk4 was successful\n", stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr(gmt.subprocess, "run", _fake_run)
    monkeypatch.setattr(gmt, "STABLE_SECONDS", 0.0)
    res = gmt.unmount_camera()
    assert res == {"unmounted": ["disk4"], "camera_firmware_written": False}

    # Test analyze_live_baseline.py --live-dir CLI
    live_orig = tmp_path / "original"
    live_uxc = live_orig / "uxc"
    live_uxc.mkdir(parents=True)
    (live_orig / "cpapp-b.bin").write_bytes(alb.OFFICIAL_CP_PATH.read_bytes())
    for name, raw in alb.load_official_bank5_uxcs().items():
        (live_uxc / name).write_bytes(raw)
    json_out = tmp_path / "diff.json"
    rc = alb.main(["--live-dir", str(live_orig), "--json-out", str(json_out)])
    assert rc == 0
    out_txt = capsys.readouterr().out
    assert "cpapp matches official=True" in out_txt
    assert json_out.is_file()
    parsed_json = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed_json["summary"]["uxc_modified_file_count"] == 0


def test_include_large_binaries_phase_a_prior_report_rescue_and_poll_timeout(tmp_path):
    assert grp._build_arg_parser().parse_args(["--live"]).poll_timeout == 45.0
    assert grp._build_arg_parser().parse_args(["--live", "--poll-timeout", "60"]).poll_timeout == 60.0

    official_uxcs = alb.load_official_bank5_uxcs()
    official_cp = alb.OFFICIAL_CP_PATH.read_bytes()
    Ext2Reader = alb._import_ext2_reader()
    with Ext2Reader(alb.NFLASHA15_PATH) as ext15:
        w15 = ext15.walk()
        bootin_bytes = ext15.read_file_bytes(ext15.read_inode(w15["/bin/bootin.elf"]["ino"]))

    large_blobs = {
        "/usr/lib/appFw.so": b"APPFW_LIVE_BLOB" * 8,
        "/usr/lib/libmpr.so": b"LIBMPR_LIVE_BLOB" * 8,
        "/system/av-cam.bin": b"AVCAM_LIVE_BLOB" * 8,
        "/usr/share/app/image_00_32_IPSX.uxc": b"IPSX_LIVE_BLOB" * 8,
    }
    files = {
        "/setting/Backup.bin": b"BK",
        "/cp/cpapp-b.bin": official_cp,
        "/usr/bin/bootin.elf": bootin_bytes,
        **large_blobs,
    }
    for name, raw in official_uxcs.items():
        files[f"/usr/share/app/{name}"] = raw

    # 1. --include-large-binaries + --skip-jit-probe pulls all 4 large binaries in Phase A
    sess_skip = StatefulMockSession(files=files, probe_report_hashes={})
    out_skip = tmp_path / "full_skip_out"
    sec_skip = tmp_path / "full_skip_mirror"
    m_skip = grp.run_gate1_session(
        sess_skip,
        out_skip,
        second_backup_dir=sec_skip,
        skip_jit_probe=True,
        include_large_binaries=True,
    )
    assert set(m_skip["phase_b_probe"]["large_binaries_pulled"]) == set(large_blobs)
    for cam_path, blob in large_blobs.items():
        name = Path(cam_path).name
        assert (out_skip / "original" / name).read_bytes() == blob
        assert (sec_skip / name).read_bytes() == blob
        assert m_skip["phase_b_probe"]["large_binaries_pulled"][cam_path]["pulled_in_phase"] == "A"

    # 2. --include-large-binaries + Phase B pulls each large binary ONCE and rescues prior stale report/tmp
    probe_hashes = {
        "/usr/bin/bootin.elf": (0, len(bootin_bytes), hashlib.sha256(bootin_bytes).hexdigest()),
        "/cp/cpapp-b.bin": (0, len(official_cp), hashlib.sha256(official_cp).hexdigest()),
        **{
            p: (0, len(blob), hashlib.sha256(blob).hexdigest())
            for p, blob in large_blobs.items()
        },
    }
    prior_report_bytes = b"PRIOR_TIMED_OUT_REPORT_BYTES"
    sess_full = StatefulMockSession(
        files={
            **files,
            "/tmp/jiritsu/a7c2_gate1.report": prior_report_bytes,
            "/tmp/jiritsu/a7c2_gate1.tmp": b"STALE_TMP",
        },
        probe_report_hashes=probe_hashes,
        report_delay_polls=1,
    )
    out_full = tmp_path / "full_probe_out"
    sec_full = tmp_path / "full_probe_mirror"
    m_full = grp.run_gate1_session(
        sess_full,
        out_full,
        second_backup_dir=sec_full,
        include_large_binaries=True,
        poll_timeout=5.0,
        poll_interval=0.01,
    )
    assert m_full["phase_b_probe"]["poll_timeout_seconds"] == 5.0
    assert m_full["phase_b_probe"]["rescued_prior_report_bytes"] == len(prior_report_bytes)
    assert m_full["phase_b_probe"]["rescued_prior_tmp_bytes"] == len(b"STALE_TMP")
    assert (out_full / "rescued_prior_report.bin").read_bytes() == prior_report_bytes
    for cam_path in large_blobs:
        assert sess_full.read_counts[cam_path] == 1
        assert m_full["phase_b_probe"]["large_binaries_pulled"][cam_path]["pulled_in_phase"] == "A"
    assert "Large Binaries Pulled" in (out_full / "GATE1_PROBE_REPORT.md").read_text(encoding="utf-8")




@pytest.mark.parametrize("timeout", [0.0, float("nan"), float("inf")])
def test_gate1_rejects_nonfinite_timeout_before_session(tmp_path, monkeypatch, timeout):
    def must_not_open():
        pytest.fail("opened a session before validating timeout")

    monkeypatch.setattr(grp, "Gate1ReadOnlySession", must_not_open)
    with pytest.raises(ValueError, match="--poll-timeout"):
        grp.main(["--live", "--poll-timeout", str(timeout), "--output-dir", str(tmp_path)])
    with pytest.raises(ValueError, match="poll_interval"):
        grp.run_gate1_session(object(), tmp_path, poll_interval=timeout)


def test_gate1_nonce_needs_host_challenge():
    nonce = b"0123456789abcdef"
    report = _build_gate1_report_blob(nonce, {})
    unbound = pgr.parse_gate1_report(report)
    assert unbound["safety_checks"]["nonce_verified"] is False
    assert "| `nonce_verified` | NOT VERIFIED |" in pgr.render_gate1_markdown(unbound)
    assert pgr.parse_gate1_report(report, expected_nonce=nonce)["safety_checks"]["nonce_verified"] is True


def test_gate1_refuses_rw_usr_mount_in_probe(tmp_path, monkeypatch):
    files = {path: b"fixture" for path in pgr.CORE_HASH_PATHS}
    report_hashes = {path: (0, len(blob), hashlib.sha256(blob).hexdigest()) for path, blob in files.items()}
    files["/setting/Backup.bin"] = b"fixture-backup"
    fake = StatefulMockSession(
        files=files, probe_report_hashes=report_hashes, report_override={"usr_options": "rw,relatime"},
    )
    monkeypatch.setattr(grp, "discover_bank5_uxc_paths", lambda **_kwargs: [])
    probe = tmp_path / "synthetic-probe.so"
    probe.write_bytes(b"synthetic-probe")
    output = tmp_path / "evidence"
    with pytest.raises(RuntimeError, match="usr_mount_ro"):
        grp.run_gate1_session(fake, output, probe_so_path=probe, poll_timeout=1)
    assert (output / "gate1_probe_report.bin").is_file()
    assert not (output / "gate1_manifest.json").exists()
    assert not pgr._check_usr_mount_ro("/dev/one /usr ext2 ro 0 0\n/dev/two /usr ext2 ro 0 0\n")


def test_gate1_deadline_is_propagated_to_both_protocol_reads(monkeypatch):
    backend = object.__new__(gmt.Bounded)
    backend.budget = 10.0
    monkeypatch.setattr(gmt, "time", types.SimpleNamespace(monotonic=lambda: 100.0))
    backend.reset(deadline=100.25)
    assert backend.timeout() == 250
    with pytest.raises(ValueError, match="finite"):
        backend.reset(deadline=float("nan"))

    observed = []

    class Driver:
        def sendSenserPacket(self, _function, _data):
            observed.append(backend.deadline)
            return 0, struct.pack("<I", 0)

    session = gmt.Gate1ReadOnlySession(_test_channel=Driver(), _test_camera=object())
    session.backend = backend
    assert session.read_path("/test-fixture", missing=True, deadline=100.25) == b""
    assert observed == [100.25, 100.25]


def test_gate1_bounds_response_before_reading_payload():
    class Driver:
        def write(self, _data):
            pass

        def getId(self):
            return (0x054C, 0x0336)

        def read(self, length):
            assert length == gmt.SonySenserDevice.SenserPacketHeader.size
            return gmt.SonySenserDevice.SenserPacketHeader.pack(
                gmt.SonySenserDevice.MAX_RESPONSE_BYTES + 1, 0x40, 1, 0, 0, 0, 0,
            )

    with pytest.raises(ValueError, match="byte budget"):
        gmt.SonySenserDevice(Driver()).sendSenserPacket(0x40, b"fixture")


@pytest.mark.parametrize("size_marker", [0, 0xFF])
def test_gate1_bk4_rejects_unbounded_extended_property(size_marker):
    record = bytearray(_build_bk4_record(b"test"))
    offset = len(record)
    struct.pack_into("<I", record, 0x100 + 0xE8 * 6 + 3 * 6 + 2, (size_marker << 24) | offset)
    struct.pack_into("<I", record, 0x20, sum(record[:0x20] + record[0x24:]))
    with pytest.raises(ValueError, match="Truncated BK4 property length"):
        gmt._parse_single_bk4(bytes(record))


def test_gate1_mode_return_timeout_is_reported_without_replacing_error(monkeypatch):
    monkeypatch.setattr(gmt.sys, "platform", "darwin")
    fake_usb = types.ModuleType("usb")
    fake_usb.__path__ = []
    fake_usb.core = types.ModuleType("usb.core")
    fake_usb.util = types.ModuleType("usb.util")
    monkeypatch.setitem(sys.modules, "usb", fake_usb)
    monkeypatch.setitem(sys.modules, "usb.core", fake_usb.core)
    monkeypatch.setitem(sys.modules, "usb.util", fake_usb.util)
    monkeypatch.setattr(gmt, "wait_normal_return", lambda _find: False)

    stop_calls = []
    session = gmt.Gate1ReadOnlySession(_test_channel=object(), _test_camera=object())
    session._live_usb = True
    session.auth = types.SimpleNamespace(stop=lambda: stop_calls.append(True))
    with pytest.raises(RuntimeError, match="恢复普通连接"):
        session.__exit__(None, None, None)
    session.__exit__(ValueError, ValueError("existing error"), None)
    assert stop_calls == [True, True]
