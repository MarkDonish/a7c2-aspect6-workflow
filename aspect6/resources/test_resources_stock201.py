"""Exercise 2.01 resource builds without touching the development artifacts."""
import json
from pathlib import Path
import shutil
import struct

import pytest

import build_resources as br
import icon_lz4k


STOCK = Path(__file__).resolve().parents[2] / "backups/stock_201_20261028/original"
IMAGE = "image_00_32_IPSX.uxc"
LABELS = ("17:6", "65:24", "5:4", "7:6", "21:9", "2.35:1")


def test_dev_resource_rebuild_matches_saved_outputs(tmp_path: Path) -> None:
    result = br.build_all(out_dir=tmp_path)
    assert result.pop("profile") == "dev_custom_looks_201"
    assert result.pop("live_device_enabled") is False
    assert result == json.loads((br.DEFAULT_OUT_DIR / "resources_manifest.json").read_text())
    for src in br.DEFAULT_OUT_DIR.rglob("*"):
        if src.is_file() and src.name != "resources_manifest.json":
            assert (tmp_path / src.relative_to(br.DEFAULT_OUT_DIR)).read_bytes() == src.read_bytes()


def _payload(data: bytes, row: dict) -> bytes:
    return data[row["payload"]:row["payload"] + row["bytes"]]


def _verify_images(before: bytes, after: bytes, n: int) -> None:
    count, base, old = br.parse_uxd_records(before)
    new_count, new_base, rows = br.parse_uxd_records(after)
    by_index = {r["index"]: r for r in rows}
    assert count == new_count == 7844 and base == new_base
    assert len(old) == n and len(rows) == n + 18
    assert sum(a != b for a, b in zip(before, after)) <= 1536
    for row in old:
        updated = by_index[row["index"]]
        assert _payload(before, row) == _payload(after, updated)
        start = row["offset"]
        end = start + row["descriptor_bytes"]
        if row["index"] == 0:
            # The 18 new descriptors reuse the donor's old compressed storage.
            assert updated["offset"] == start and updated["payload"] == len(before)
            end -= 4
        else:
            assert row == updated
        assert before[start:end] == after[start:end]
    font = Path(br.load_spec()["paths"]["arial_bold_font"])
    for i in range(18):
        row = by_index[7808 + i]
        pixels, _ = icon_lz4k.decode(_payload(after, row))
        w, h, _, expected = br.render_aspect_icon(LABELS[i % 6], 6 <= i < 12, i >= 12, font)
        assert (row["width"], row["height"]) == (w, h)
        assert pixels == expected


def _verify_strings(source: Path, output: Path) -> None:
    files = sorted(source.glob("string_*.uxc"))
    assert len(files) == len(list(output.glob("string_*.uxc"))) == 68
    for path in files:
        before = path.read_bytes()
        after = (output / path.name).read_bytes()
        count, base, key, old = br.parse_string_uxc(before)
        new_count, new_base, new_key, new = br.parse_string_uxc(after)
        assert (count, base, key) == (new_count, new_base, new_key)
        assert set(new) - set(old) == set(range(998, 1004))
        assert before[:16 + 998 * 2] == after[:16 + 998 * 2]
        assert before[16 + 1004 * 2:] == after[16 + 1004 * 2:len(before)]
        assert all(new[slot] == entry for slot, entry in old.items())
        for slot, label in enumerate(LABELS, 998):
            assert new[slot][2] == struct.pack("<I", key + slot) + label.encode("ascii") + b"\0"


def test_stock_resources(tmp_path: Path) -> None:
    manifest = br.build_all(profile="stock_201", baseline_dir=STOCK, out_dir=tmp_path)
    assert json.loads((tmp_path / "resources_manifest.json").read_text()) == manifest
    assert manifest["profile"] == "stock_201"
    assert manifest["string_uxc"]["repacked_files"] == 0
    assert manifest["verification"]["existing_icons_verified"] == 3511
    assert manifest["verification"]["existing_string_slots_per_file"] == 2860
    assert manifest["preserved_custom_looks"]["english_samples"] == {}
    _verify_images((STOCK / IMAGE).read_bytes(), (tmp_path / IMAGE).read_bytes(), 3511)
    _verify_strings(STOCK / "uxc", tmp_path / "uxc")


def _custom_image() -> bytes:
    data = bytearray((STOCK / IMAGE).read_bytes())
    _, base, rows = br.parse_uxd_records(data)
    # Move slot 1's payload in the synthetic input to make room for descriptor 7835.
    row = rows[1]
    pos = row["payload"]
    struct.pack_into("<I", data, row["offset"] + 16, len(data) - row["offset"] - 4)
    data.extend(_payload(data, row))
    br.pad4(data)
    pixels = icon_lz4k.encode(b"\x12\x34" * 80 * 60)
    struct.pack_into("<H", data, 16 + 7835 * 2, (pos - base) // 4)
    struct.pack_into("<IIHHII", data, pos, 0x1A000000 + 7835, 0xC0000000, 70, 60,
                     len(pixels), len(data) - pos - 4)
    data.extend(pixels)
    br.pad4(data)
    return bytes(data)


def test_custom_resources_preserve_icon_and_string(tmp_path: Path) -> None:
    src, out = tmp_path / "input", tmp_path / "out"
    strings = src / "resources"
    shutil.copytree(STOCK / "uxc", strings)
    image = _custom_image()
    (src / IMAGE).write_bytes(image)
    english = strings / "string_english_horizontal.uxc"
    data = bytearray(english.read_bytes())
    _, base, key, _ = br.parse_string_uxc(data)
    # 2850 already has a stock record. Redirect only the synthetic input's word.
    struct.pack_into("<H", data, 16 + 2850 * 2, (len(data) - base) // 4)
    data.extend(struct.pack("<I", key + 2850) + b"Custom label\0")
    br.pad4(data)
    english.write_bytes(data)
    manifest = br.build_all(profile="custom_201", baseline_dir=src, out_dir=out)
    assert manifest["profile"] == "custom_201"
    assert 7835 in manifest["verification"]["preserved_icon_indices"]
    _verify_images(image, (out / IMAGE).read_bytes(), 3512)
    _verify_strings(strings, out / "uxc")
    assert br.parse_string_uxc((out / "uxc" / english.name).read_bytes())[-1][2850][2][4:] == b"Custom label\0"


def test_stock_rejects_changed_language_and_custom_rejects_busy_slots(tmp_path: Path) -> None:
    src, out = tmp_path / "flat", tmp_path / "out"
    shutil.copytree(STOCK / "uxc", src)
    shutil.copyfile(STOCK / IMAGE, src / IMAGE)
    path = src / "string_english_horizontal.uxc"
    bank, _ = br.patch_string_bank(path.read_bytes(), br.load_spec()["aspect_ratios"], ())
    path.write_bytes(bank)
    with pytest.raises(ValueError, match="language"):
        br.build_all(profile="stock_201", baseline_dir=src, out_dir=out)
    with pytest.raises(ValueError, match="occupied"):
        br.build_all(profile="custom_201", baseline_dir=src, out_dir=out)
    assert not (out / IMAGE).exists()
    shutil.copyfile(STOCK / "uxc" / path.name, path)
    image, _, _ = br.patch_image_bank((src / IMAGE).read_bytes(), br.load_spec()["aspect_ratios"],
                                       Path(br.load_spec()["paths"]["arial_bold_font"]), ())
    (src / IMAGE).write_bytes(image)
    with pytest.raises(ValueError, match="not empty"):
        br.build_all(profile="custom_201", baseline_dir=src, out_dir=out)


def test_resources_rejects_output_inside_input(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="protected"):
        br.build_all(profile="custom_201", baseline_dir=tmp_path, out_dir=tmp_path)
    assert not list(tmp_path.iterdir())
