"""Comprehensive offline test suite for A7C II custom aspect UXC/UXD resource builder."""

from __future__ import annotations

import json
from pathlib import Path
import struct
from random import Random
import sys

from PIL import Image
import pytest

RESOURCES_DIR = Path(__file__).resolve().parent
if str(RESOURCES_DIR) not in sys.path:
    sys.path.insert(0, str(RESOURCES_DIR))

import build_resources as br  # noqa: E402
import icon_lz4k  # noqa: E402


@pytest.fixture(scope="module")
def spec() -> dict:
    return br.load_spec()


@pytest.fixture(scope="module")
def built_manifest(spec: dict) -> dict:
    out_dir = RESOURCES_DIR / "out"
    manifest_path = out_dir / "resources_manifest.json"
    if not manifest_path.exists():
        return br.build_all(out_dir=out_dir)
    return json.loads(manifest_path.read_text("utf8"))


def test_lz4k_roundtrip_and_block_boundaries():
    pixels = bytes(range(256)) * 25  # 6400 bytes -> 4096 + 2304
    encoded = icon_lz4k.encode(pixels)
    decoded, blocks = icon_lz4k.decode(encoded)
    assert decoded == pixels
    assert [b["output_bytes"] for b in blocks] == [4096, 2304]

    large = (bytes(range(128)) * 75)[:9600]  # 9600 bytes -> 4096 + 4096 + 1408
    dec_large, blocks_large = icon_lz4k.decode(icon_lz4k.encode(large))
    assert dec_large == large
    assert [b["output_bytes"] for b in blocks_large] == [4096, 4096, 1408]


def test_lz4k_rejects_malformed_streams():
    with pytest.raises(ValueError):
        icon_lz4k.encode(b"")
    with pytest.raises(ValueError, match="F0"):
        icon_lz4k.decode(b"\x00\x00")
    with pytest.raises(ValueError, match="Truncated literal"):
        icon_lz4k.decode(b"\xf0\x00\x41")
    with pytest.raises(ValueError, match="end marker"):
        icon_lz4k.decode(b"\xf0\x00" + b"A" * 8)
    with pytest.raises(ValueError, match="block boundary"):
        icon_lz4k.decode(b"\xf0\x01\x00\x05\x00")
    with pytest.raises(ValueError, match="pending flags"):
        icon_lz4k.decode(b"\xf0\x06\x41\x00\x00")


def test_lz4k_rejects_inputs_outside_the_release_block_profile():
    with pytest.raises(ValueError, match="Compressed block"):
        icon_lz4k.encode(Random(0).randbytes(4096))
    with pytest.raises(ValueError, match="empty"):
        icon_lz4k.decode(b"")


@pytest.mark.parametrize(("parse", "magic"), [
    (br.parse_string_uxc, b"uxc\x07"),
    (br.parse_uxd_records, b"uxd\x07"),
])
def test_truncated_resource_headers_are_reported_as_format_errors(parse, magic):
    with pytest.raises(ValueError, match="header"):
        parse(magic)


def test_all_3513_live_icons_decode(spec: dict):
    live_dir = Path(spec["paths"]["live_baseline_dir"])
    live_img = (live_dir / "image_00_32_IPSX.uxc").read_bytes()
    count, _, rows = br.parse_uxd_records(live_img)
    assert count == 7844
    assert len(rows) == 3513
    for row in rows:
        dec, _ = icon_lz4k.decode(live_img[row["payload"] : row["payload"] + row["bytes"]])
        assert len(dec) > 0


def test_rendered_icon_dimensions_and_palette(spec: dict):
    font_path = Path(spec["paths"]["arial_bold_font"])
    for ratio in spec["aspect_ratios"]:
        w_n, h_n, s_n, raw_n = br.render_aspect_icon(ratio["label"], selected=False, menu=False, font_path=font_path)
        w_s, h_s, s_s, raw_s = br.render_aspect_icon(ratio["label"], selected=True, menu=False, font_path=font_path)
        w_m, h_m, s_m, raw_m = br.render_aspect_icon(ratio["label"], selected=False, menu=True, font_path=font_path)

        assert (w_n, h_n, s_n, len(raw_n)) == (70, 60, 80, 9600)
        assert (w_s, h_s, s_s, len(raw_s)) == (70, 60, 80, 9600)
        assert (w_m, h_m, s_m, len(raw_m)) == (76, 40, 80, 6400)

        # Verify normal fill 0xDDDF vs selected fill 0xD53F (#DD5533)
        px_n = {struct.unpack_from("<H", raw_n, i)[0] for i in range(0, len(raw_n), 2)}
        px_s = {struct.unpack_from("<H", raw_s, i)[0] for i in range(0, len(raw_s), 2)}
        assert 0xDDDF in px_n and 0xD53F not in px_n
        assert 0xD53F in px_s and 0xDDDF not in px_s
        assert 0x000F in px_n and 0x000F in px_s

        # Verify menu compact crop matches centered rows [10..50) of Fn Normal at x+3
        for y in range(40):
            src_row = raw_n[((y + 10) * 80) * 2 : ((y + 10) * 80 + 70) * 2]
            dst_row = raw_m[(y * 80 + 3) * 2 : (y * 80 + 73) * 2]
            assert dst_row == src_row


def test_string_bank_overflow_repacking(spec: dict):
    # Case 1: Obsolete trailing bytes push (len(before) - base) // 4 >= 0xFFFF.
    # Case 2: (len(before) - base) // 4 < 0xFFFF (e.g. 0xFFF8), but appending 6 strings crosses 0xFFFF.
    count = 2866
    id_base = 0x1E00A000
    base = br.align4(16 + 2 * count)  # 0x1674
    header = bytearray(b"uxc\x07\x00\x00\x00\x00\x08\x00\x05\x00" + struct.pack("<I", count * 0x1001))

    samples = {
        10: "short",
        0xB2C: "GR4 CineG",
        0xB2D: "Classic Chrome",
        0xB2E: "M Smooth",
        0xB2F: "GR4 CineY",
        0xB30: "Polaroid",
        0xB31: "GR Negative Film Very Long Sample String To Go Last",
    }

    def make_bank(gap_words: int, tail_bytes: int) -> bytes:
        table = bytearray(b"\xff\xff" * count)
        body = bytearray(b"\x00" * (gap_words * 4))
        for slot, text in samples.items():
            word = len(body) // 4
            assert word < 0xFFFF
            struct.pack_into("<H", table, 2 * slot, word)
            rec = struct.pack("<I", id_base + slot) + text.encode("utf8") + b"\x00"
            rec += bytes((-len(rec)) % 4)
            body.extend(rec)
        body.extend(b"\x00" * tail_bytes)
        return bytes(header + table + body)

    # Case 1: len(before) already past 0xFFFF words due to obsolete tail
    synthetic_tail = make_bank(gap_words=0xFF00, tail_bytes=0x400)
    assert (len(synthetic_tail) - base) // 4 >= 0xFFFF

    # Case 2: len(before) is 0xFFF9 words (< 0xFFFF), appending 6 strings (16 words, last starts at +13 words) crosses 0xFFFF
    synthetic_boundary = make_bank(gap_words=0xFF00, tail_bytes=0)
    current_words = (len(synthetic_boundary) - base) // 4
    synthetic_boundary += b"\x00" * ((0xFFF9 - current_words) * 4)
    assert (len(synthetic_boundary) - base) // 4 == 0xFFF9

    for synthetic in (synthetic_tail, synthetic_boundary):
        patched, info = br.patch_string_bank(synthetic, spec["aspect_ratios"])
        assert info["repacked"] is True
        assert info["max_word"] < 0xFFFF
        assert len(patched) < len(synthetic)
        _, _, _, entries = br.parse_string_uxc(patched)
        for slot, text in samples.items():
            assert entries[slot][2][4:-1].decode("utf8") == text
        for ratio in spec["aspect_ratios"]:
            slot = ratio["string_slot"]
            assert entries[slot][2][4:-1].decode("ascii") == ratio["label"]


def test_patched_image_bank_integrity_and_custom_looks(spec: dict, built_manifest: dict):
    live_dir = Path(spec["paths"]["live_baseline_dir"])
    out_dir = RESOURCES_DIR / "out"
    before = (live_dir / "image_00_32_IPSX.uxc").read_bytes()
    after = (out_dir / "image_00_32_IPSX.uxc").read_bytes()

    expected_img = spec["live_baseline_hashes"]["/usr/share/app/image_00_32_IPSX.uxc"]
    assert len(before) == expected_img["size"]
    assert br.sha256_hex(before) == expected_img["sha256"]
    assert len(after) % 4 == 0
    assert len(after) == built_manifest["image_00_32_IPSX"]["output_bytes"]
    assert br.sha256_hex(after) == built_manifest["image_00_32_IPSX"]["output_sha256"]

    _, base_b, rows_b = br.parse_uxd_records(before)
    _, base_a, rows_a = br.parse_uxd_records(after)
    assert base_b == base_a == 0x3D58
    assert len(rows_b) == 3513
    assert len(rows_a) == 3531

    by_b = {r["index"]: r for r in rows_b}
    by_a = {r["index"]: r for r in rows_a}

    assert built_manifest["image_00_32_IPSX"]["zero_shift"] is True
    donor_index = built_manifest["image_00_32_IPSX"]["donor_index"]
    assert donor_index == 0

    # Verify all 3513 existing icons (only donor 0 payload relocated to EOF; all other 3512 completely unshifted)
    for idx, rb in by_b.items():
        ra = by_a[idx]
        assert (ra["flags"], ra["width"], ra["height"], ra["bytes"]) == (
            rb["flags"],
            rb["width"],
            rb["height"],
            rb["bytes"],
        )
        assert after[ra["payload"] : ra["payload"] + ra["bytes"]] == before[rb["payload"] : rb["payload"] + rb["bytes"]]
        assert ra["offset"] == rb["offset"]
        assert ra["word"] == rb["word"]
        if idx == donor_index:
            assert ra["payload"] == built_manifest["image_00_32_IPSX"]["donor_new_payload"]
        else:
            assert ra["payload"] == rb["payload"]
            assert ra["relative"] == rb["relative"]

    # Specifically verify custom looks 0x1E9E, 0x1E9F and slot 130 stay 100% unshifted
    assert by_a[0x1E9E]["offset"] == 0x2B020
    assert by_a[0x1E9F]["offset"] == 0x2B00C
    assert by_a[130]["payload"] == by_b[130]["payload"]

    # Verify A7PFBK01 trailer preserved in-place unshifted
    assert after[0x97F072:0x97F324] == before[0x97F072:0x97F324]
    assert after[0x97F324 - 8 : 0x97F324] == b"A7PFBK01"

    # Verify slots 0x1EA0..0x1EA3 intact and slots 0x1E92..0x1E9D still 0xFFFF
    for idx in range(0x1EA0, 0x1EA4):
        assert by_a[idx]["bytes"] == by_b[idx]["bytes"]
    for idx in range(0x1E92, 0x1E9E):
        assert struct.unpack_from("<H", after, 16 + 2 * idx)[0] == 0xFFFF

    # Verify all 18 new icons decompress bit-for-bit to rendered RGBA4444 pixels
    font_path = Path(spec["paths"]["arial_bold_font"])
    new_specs = br.build_icon_specs(spec["aspect_ratios"])
    assert len(new_specs) == 18
    for item in new_specs:
        idx = item["index"]
        ra = by_a[idx]
        assert ra["flags"] == 0xC0000000
        assert ra["payload"] % 4 == 0
        assert ra["payload"] >= len(before)
        w, h, _, expected_raw = br.render_aspect_icon(item["label"], item["selected"], item["menu"], font_path)
        assert (ra["width"], ra["height"]) == (w, h)
        dec, _ = icon_lz4k.decode(after[ra["payload"] : ra["payload"] + ra["bytes"]])
        assert dec == expected_raw

    # Verify ARD1 rollback diff size stays well under 2 KiB (< 1 MiB budget)
    tools_dir = str(Path(spec["paths"]["workspace"]) / "guard" / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import ard_tool  # noqa: E402

    _, _, chunks = ard_tool.diff_chunks(live_dir / "image_00_32_IPSX.uxc", out_dir / "image_00_32_IPSX.uxc")
    assert sum(len(c[1]) for c in chunks) <= 2048


def test_all_68_string_uxc_outputs_preserve_existing_and_custom_looks(spec: dict, built_manifest: dict):
    live_uxc = Path(spec["paths"]["live_baseline_dir"]) / "uxc"
    out_uxc = RESOURCES_DIR / "out" / "uxc"

    in_files = sorted(live_uxc.glob("string_*.uxc"))
    out_files = sorted(out_uxc.glob("string_*.uxc"))
    assert len(in_files) == 68
    assert [p.name for p in out_files] == [p.name for p in in_files]

    for in_path, out_path in zip(in_files, out_files):
        before = in_path.read_bytes()
        after = out_path.read_bytes()
        assert len(after) % 4 == 0
        f_info = built_manifest["string_uxc"]["files"][in_path.name]
        assert len(after) == f_info["output_bytes"]
        assert br.sha256_hex(after) == f_info["output_sha256"]

        cnt_b, base_b, id_b, ent_b = br.parse_string_uxc(before)
        cnt_a, base_a, id_a, ent_a = br.parse_string_uxc(after)
        assert cnt_b == cnt_a == 2866
        assert base_b == base_a
        assert id_b == id_a == 0x1E00A000
        assert len(ent_a) == len(ent_b) + 6

        # All 2866 slots: existing populated strings (incl. 0x200AB2C..0x200AB31) byte-for-byte identical
        for slot in range(2866):
            word_a = struct.unpack_from("<H", after, 16 + 2 * slot)[0]
            if word_a != 0xFFFF:
                assert word_a < 0xFFFF
            if slot in ent_b:
                assert ent_a[slot][2] == ent_b[slot][2]
            elif 998 <= slot <= 1003:
                assert word_a != 0xFFFF
            else:
                assert word_a == 0xFFFF

        # All 6 custom looks must exist
        for look_slot in range(0xB2C, 0xB32):
            assert look_slot in ent_a

        # All 6 new aspect strings match spec
        for ratio in spec["aspect_ratios"]:
            slot = ratio["string_slot"]
            expected_key = id_a + slot
            raw = ent_a[slot][2]
            assert struct.unpack_from("<I", raw, 0)[0] == expected_key
            assert raw[4:-1].decode("ascii") == ratio["label"]
            assert raw[-1:] == b"\x00"


def test_preview_sheet_and_manifest_consistency(built_manifest: dict):
    png_path = RESOURCES_DIR / "out" / "icons_preview_sheet.png"
    assert png_path.exists()
    png_bytes = png_path.read_bytes()
    assert br.sha256_hex(png_bytes) == built_manifest["preview_sheet"]["sha256"]
    with Image.open(png_path) as im:
        assert (im.width, im.height) == (
            built_manifest["preview_sheet"]["width"],
            built_manifest["preview_sheet"]["height"],
        )
        assert im.width > 0 and im.height > 0
    assert built_manifest["verification"]["all_6_custom_looks_preserved"] is True
    assert built_manifest["verification"]["existing_icons_verified"] == 3513
    assert built_manifest["verification"]["new_icons_verified"] == 18
    assert built_manifest["verification"]["string_files_verified"] == 68
