"""Offline CP stock and custom build checks on isolated inputs and outputs."""
import hashlib
import json
from pathlib import Path
import struct

import pytest
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
)

import build_cp as cp


STOCK = cp.WORKSPACE / "backups/stock_201_20261028/original"


def test_dev_cp_rebuild_matches_saved_outputs(tmp_path: Path) -> None:
    result = cp.build(out_dir=tmp_path)
    assert result.pop("profile") == "dev_custom_looks_201"
    assert result == json.loads(cp.OUT_MANIFEST.read_text())
    assert hashlib.sha256((tmp_path / cp.OUT_BIN.name).read_bytes()).hexdigest() == result["output_binary"]["sha256"]
    assert (tmp_path / cp.RE_MAP_JSON.name).read_bytes() == cp.RE_MAP_JSON.read_bytes()


def _exercise_cp(binary: bytes, symbols: dict) -> None:
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    start = cp.TEXT_CAVE_START & ~0xFFF
    mu.mem_map(start, 0x3000)
    mu.mem_write(start, binary[start - cp.BASE_VA:start - cp.BASE_VA + 0x3000])
    src, dst, stop = 0x2000000, 0x2000020, 0x2002000
    mu.mem_map(src, 0x3000)

    def call(name: str, *args: int) -> int:
        for reg, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            mu.reg_write(reg, value)
        mu.reg_write(UC_ARM_REG_SP, stop)
        mu.reg_write(UC_ARM_REG_LR, stop | 1)
        mu.emu_start(int(symbols[name], 16) | 1, stop, count=5000)
        assert mu.reg_read(UC_ARM_REG_PC) == stop
        return mu.reg_read(UC_ARM_REG_R0)

    # 7008 active pixels with a 128-pixel aligned backing canvas.
    mu.mem_write(src, struct.pack("<6H", 7040, 4672, 7008, 4672, 0, 0))
    sizes = [(7008, 2472), (7008, 2584), (5840, 4672), (5456, 4672), (7008, 3000), (7008, 2984)]
    for wire, (w, h) in enumerate(sizes, 5):
        assert call("aspect_cp_select", wire) == 2
        selected = struct.unpack("<I", mu.mem_read(int(symbols["aspect_selected_custom"], 16), 4))[0]
        assert selected == wire - 1
        assert call("aspect_crop_geometry", src, selected, 0, dst) == 1
        assert struct.unpack("<6H", mu.mem_read(dst, 12)) == (
            7040, 4672, w, h, (7008 - w) // 2, (4672 - h) // 2)


def test_stock_cp(tmp_path: Path) -> None:
    result = cp.build(profile="stock_201", baseline_dir=STOCK, out_dir=tmp_path)
    assert json.loads((tmp_path / cp.OUT_MANIFEST.name).read_text()) == result
    assert result["profile"] == "stock_201" and result["live_device_enabled"] is False
    anchors = json.loads((tmp_path / cp.RE_MAP_JSON.name).read_text())
    assert anchors["custom_look_preservation"]["spans"] == []
    assert result["custom_look_preservation"]["spans_checked"] == 0
    assert len(anchors["caves"]) == 3 and all(c["all_zero"] for c in anchors["caves"].values())
    before = (STOCK / "cpapp-b.bin").read_bytes()
    after = (tmp_path / "cpapp-b.bin").read_bytes()
    assert len(after) - len(before) == result["output_binary"]["size_delta"] == 0
    assert hashlib.sha256(after).hexdigest() == result["output_binary"]["sha256"]
    diff = sum(a != b for a, b in zip(before, after))
    assert 0 < diff == result["output_binary"]["diff_byte_count"] < 8192
    assert len(result["hooks"]) == len(anchors["hooks"]) == 14
    for hook in result["hooks"]:
        off = int(hook["off"], 16)
        assert before[off:off + 4].hex() == hook["before_hex"]
        assert after[off:off + 4].hex() == hook["patched_hex"] != hook["before_hex"]
    boot, = result["mmu_patches"]
    assert after[0x508B44:0x508B48].hex() == boot["after_hex"] != boot["before_hex"]
    assert int(boot["boot_wrapper_va"], 16) == cp.BOOT_WRAPPER_START
    off = cp.BOOT_WRAPPER_START - cp.BASE_VA
    assert any(after[off:off + boot["boot_wrapper_bytes"]])
    for _, va, expected in cp.STOCK_RW_GUARD_SITES:
        assert after[va - cp.BASE_VA:va - cp.BASE_VA + 4].hex() == expected
    _exercise_cp(after, result["symbols"])


def test_custom_cp_preserves_changes_and_refuses_busy_cave(tmp_path: Path) -> None:
    src = tmp_path / "input"
    src.mkdir()
    data = bytearray((STOCK / "cpapp-b.bin").read_bytes())
    data[0x8000] ^= 1
    path = src / "cpapp-b.bin"
    path.write_bytes(data)
    out = tmp_path / "result"
    result = cp.build(profile="custom_201", baseline_dir=src, out_dir=out)
    assert result["profile"] == "custom_201"
    assert result["custom_look_preservation"]["spans_checked"] == 1
    assert result["input_binary"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert (out / path.name).read_bytes()[0x8000] == data[0x8000]
    with pytest.raises(ValueError, match="cpapp-b.bin"):
        cp.build(profile="stock_201", baseline_dir=src, out_dir=tmp_path / "bad")
    data[0x11B800 - cp.BASE_VA] = 1
    path.write_bytes(data)
    with pytest.raises((AssertionError, ValueError), match="0x11b800"):
        cp.build(profile="custom_201", baseline_dir=src, out_dir=tmp_path / "bad")
    assert not (tmp_path / "bad" / path.name).exists()


def test_cp_refuses_linked_outputs_and_changed_mmu_sites(tmp_path: Path) -> None:
    src = tmp_path / "input"
    src.mkdir()
    out = tmp_path / "out"
    out.mkdir()
    path = src / "cpapp-b.bin"
    data = bytearray((STOCK / path.name).read_bytes())
    path.write_bytes(data)
    link = out / path.name
    link.symlink_to(path)
    with pytest.raises(ValueError, match="linked"):
        cp.build("custom_201", src, out)
    assert path.read_bytes() == data
    for va in (0x610B44, 0x610B2C, 0x612E50):
        off = va - cp.BASE_VA
        data[off] ^= 1
        path.write_bytes(data)
        with pytest.raises(AssertionError):
            cp.scan_cp_anchors.scan(False, profile="custom_201", baseline_dir=src)
        data[off] ^= 1
