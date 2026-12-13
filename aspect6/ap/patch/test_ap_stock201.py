"""Read back and emulate AP builds made entirely under pytest's tmp_path."""
import hashlib
import json
from pathlib import Path
import shutil
import struct

from elftools.elf.elffile import ELFFile
import pytest
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_X0

import build_ap as ap


STOCK = ap.WORKSPACE / "backups/stock_201_20261028/original"


def test_dev_ap_rebuild_matches_saved_outputs(tmp_path: Path) -> None:
    result = ap.build(out_dir=tmp_path)
    assert result.pop("profile") == "dev_custom_looks_201"
    assert result == json.loads(ap.OUT_MANIFEST.read_text())
    assert hashlib.sha256((tmp_path / ap.OUT_SO.name).read_bytes()).hexdigest() == result["output_binary"]["sha256"]
    for path in (ap.scan_ap_anchors.OUT_JSON, ap.scan_ap_anchors.OUT_WIDGET_H):
        assert (tmp_path / path.name).read_bytes() == path.read_bytes()


def _exercise_ap(binary: bytes, symbols: dict) -> None:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(ap.RX_VA, ap.RX_SIZE)
    mu.mem_write(ap.RX_VA, binary[ap.RX_FILE_OFF:ap.RW_FILE_OFF])
    obj, stop = 0x10000000, 0x10001000
    mu.mem_map(obj, 0x2000)

    def accepted(name: str, arg: int) -> None:
        mu.reg_write(UC_ARM64_REG_X0, arg)
        mu.reg_write(UC_ARM64_REG_LR, stop)
        mu.emu_start(int(symbols[name], 16), stop, count=1000)
        assert mu.reg_read(UC_ARM64_REG_PC) == stop
        assert mu.reg_read(UC_ARM64_REG_X0) == 1

    ratios = json.loads(ap.SPEC_PATH.read_text())["aspect_ratios"]
    pairs = {tuple(pair) for r in ratios for pair in r["sizes_ff_apsc"]}
    assert len(pairs) == 18
    for w, h in pairs:
        for dims in ((w, h), (h, w)):
            mu.mem_write(obj + 0xB84, struct.pack("<II", *dims))
            accepted("aspect_native_still_size", obj)
    for alias in range(5632, 5638):
        accepted("aspect_ap_option_gate", alias)


def test_stock_ap(tmp_path: Path) -> None:
    result = ap.build(profile="stock_201", baseline_dir=STOCK, out_dir=tmp_path)
    assert json.loads((tmp_path / ap.OUT_MANIFEST.name).read_text()) == result
    assert result["profile"] == "stock_201" and result["live_device_enabled"] is False
    anchors = json.loads((tmp_path / ap.scan_ap_anchors.OUT_JSON.name).read_text())
    assert len(anchors["native_symbols"]) == 58
    assert anchors["widget_allocations"]["count"] == 158
    assert anchors["custom_look_preservation"]["spans"] == []
    assert result["custom_look_preservation"]["spans_checked"] == 0
    before = (STOCK / "appFw.so").read_bytes()
    path = tmp_path / "appFw.so"
    after = path.read_bytes()
    assert hashlib.sha256(after).hexdigest() == result["output_binary"]["sha256"]
    assert len(after) - len(before) == result["output_binary"]["size_delta"] == 51288
    assert len(result["hooks"]) == len(anchors["hooks"]) == 45
    for hook in result["hooks"]:
        off = int(hook["va"], 16)
        assert before[off:off + 4].hex() == hook["before_hex"]
        assert after[off:off + 4].hex() == hook["patched_hex"] != hook["before_hex"]
    with path.open("rb") as f:
        elf = ELFFile(f)
        assert elf.header["e_phnum"] == 8
        loads = [s["p_vaddr"] for s in elf.iter_segments(type="PT_LOAD")]
        assert loads == [0, ap.RX_VA, ap.RW_VA, 0x051B7718] == sorted(set(loads))
    assert struct.unpack_from("<IQ", after, 0x05A4EC7C) == (10, ap.RW_VA)
    assert len(result["leaf33_updates"]) == 4
    for item in result["leaf33_updates"]:
        for pos in (int(item["rela_file_off"], 16) + 16, int(item["data_file_off"], 16)):
            assert struct.unpack_from("<Q", after, pos)[0] == int(item["new_val"], 16)
    table = after[ap.RW_FILE_OFF:ap.RW_FILE_OFF + 10 * 184]
    assert table[:4 * 184] == before[0x05983618:0x05983618 + 4 * 184]
    for i in range(6):
        row = (i + 4) * 184
        assert struct.unpack_from("<4I", table, row) == (
            5632 + i, 5632 + i, 0x0200A3E6 + i, 0x02001E8C + i)
        assert struct.unpack_from("<II", table, row + 0x48) == (0x02001E80 + i, 0x02001E86 + i)
        assert struct.unpack_from("<I", table, row + 0x60)[0] == 4 + i
    _exercise_ap(after, result["symbols"])


def test_custom_ap_preserves_rodata_and_rejects_hook(tmp_path: Path) -> None:
    src = tmp_path / "input"
    src.mkdir()
    path = src / "appFw.so"
    with (STOCK / path.name).open("rb") as f:
        pos = ELFFile(f).get_section_by_name(".rodata")["sh_offset"] + 0x100
    data = bytearray((STOCK / path.name).read_bytes())
    data[pos] ^= 1
    data[pos + 12] ^= 2
    path.write_bytes(data)
    out = tmp_path / "result"
    result = ap.build(profile="custom_201", baseline_dir=src, out_dir=out)
    assert result["profile"] == "custom_201"
    assert result["custom_look_preservation"]["spans_checked"] == 1
    assert result["input_binary"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert (out / path.name).read_bytes()[pos:pos + 13] == data[pos:pos + 13]
    with pytest.raises(ValueError, match="appFw.so"):
        ap.build(profile="stock_201", baseline_dir=src, out_dir=tmp_path / "bad")
    data[int(result["hooks"][0]["va"], 16)] ^= 1
    path.write_bytes(data)
    with pytest.raises((ValueError, AssertionError), match="01_option_reg"):
        ap.build(profile="custom_201", baseline_dir=src, out_dir=tmp_path / "bad")
    assert not (tmp_path / "bad" / path.name).exists()


def test_custom_ap_rejects_layout_changes_and_spans_across_intact_hook(tmp_path: Path) -> None:
    path = tmp_path / "appFw.so"
    shutil.copyfile(STOCK / path.name, path)
    with pytest.raises(ValueError, match="protected"):
        ap.build("custom_201", tmp_path, tmp_path)
    for offset, name in (
        (0x40 + 56, "PHDR"), (0x05983618, "aspect_option_table"), (0x05A4EC7C, "Leaf 33"),
        (0xE35FA8 + 16, "leaf33_table_ptr"), (0x051A82A0, "widget factory"),
    ):
        with path.open("r+b") as f:
            f.seek(offset)
            original = f.read(1)
            f.seek(offset)
            f.write(bytes([original[0] ^ 1]))
            f.flush()
            with pytest.raises((ValueError, AssertionError), match=name):
                ap.scan_ap_anchors.scan(False, profile="custom_201", baseline_dir=tmp_path)
            f.seek(offset)
            f.write(original)
    with path.open("r+b") as f:
        for off in (0x167919C - 1, 0x167919C + 4):
            f.seek(off)
            value = f.read(1)[0]
            f.seek(off)
            f.write(bytes([value ^ 1]))
    with pytest.raises(AssertionError, match="01_option_reg overlaps"):
        ap.scan_ap_anchors.scan(False, profile="custom_201", baseline_dir=tmp_path)
