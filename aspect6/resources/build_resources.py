"""Build offline UXC/UXD resource banks for A7C II (ILCE-7CM2 2.01) 6 custom aspect ratios.

Reads exclusively from the live 2026-11-23 baseline specified in
aspect6/config/aspect6_spec.json and writes patched resources strictly into
aspect6/resources/out/. Preserves all existing 6 custom looks.
"""

from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct
import sys
from typing import Any

from PIL import Image, ImageDraw, ImageFont

try:
    from .icon_lz4k import decode, encode
except ImportError:
    from icon_lz4k import decode, encode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "config"))
from offline_paths import SPEC_PATH, check_output, load_spec, validate_language_table, write_output  # noqa: E402
DEFAULT_OUT_DIR = Path(__file__).resolve().parent / "out"

UXD_MAGIC = b"uxd\x07"
UXC_MAGIC = b"uxc\x07"
UXD_VALID_FLAGS = (0xC0000000, 0xC8000000, 0x40000000, 0x48000000)
ICON_STRIDE = 80


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def align4(value: int) -> int:
    return (value + 3) & ~3


def pad4(buf: bytearray) -> None:
    rem = (-len(buf)) % 4
    if rem:
        buf.extend(bytes(rem))


def parse_uxd_records(data: bytes) -> tuple[int, int, list[dict[str, int]]]:
    """Parse a Sony UXD image bank and return (count, data_base, records)."""
    if len(data) < 16 or data[:4] != UXD_MAGIC or struct.unpack_from("<H", data, 10)[0] != 0:
        raise ValueError("Invalid UXD header")
    packed = struct.unpack_from("<I", data, 12)[0]
    count = packed & 0x1FFF
    if (packed >> 13) != (count + 1) // 2:
        raise ValueError(f"Unexpected UXD count encoding: {packed:#x}")
    base = align4(16 + 2 * count)
    if base > len(data):
        raise ValueError("Truncated UXD index table")
    rows: list[dict[str, int]] = []
    for index in range(count):
        word = struct.unpack_from("<H", data, 16 + 2 * index)[0]
        if word == 0xFFFF:
            continue
        at = base + 4 * word
        if at + 20 > len(data):
            raise ValueError(f"Truncated UXD descriptor at slot {index}")
        key, flags = struct.unpack_from("<II", data, at)
        if key != 0x1A000000 + index or flags not in UXD_VALID_FLAGS:
            raise ValueError(f"Invalid UXD descriptor at slot {index}: key={key:#x} flags={flags:#x}")
        relpos = 36 if (flags & 0x08000000) else 16
        if at + relpos + 4 > len(data):
            raise ValueError(f"Truncated UXD descriptor at slot {index}")
        width, height = struct.unpack_from("<HH", data, at + 8)
        comp_bytes, rel = struct.unpack_from("<II", data, at + relpos - 4)
        payload = at + 4 + rel
        if payload + comp_bytes > len(data):
            raise ValueError(f"UXD payload out of bounds at slot {index}")
        rows.append(
            {
                "index": index,
                "word": word,
                "offset": at,
                "flags": flags,
                "width": width,
                "height": height,
                "bytes": comp_bytes,
                "payload": payload,
                "relative": rel,
                "relative_field": relpos,
                "descriptor_bytes": relpos + 4,
            }
        )
    return count, base, rows


def render_aspect_icon(
    label: str,
    selected: bool,
    menu: bool,
    font_path: Path,
) -> tuple[int, int, int, bytes]:
    """Render an aspect ratio icon into RGBA4444 with 80-pixel stride."""
    font_size = 20
    font = ImageFont.truetype(str(font_path), font_size)
    while font.getbbox(label)[2] - font.getbbox(label)[0] > 60:
        font_size -= 1
        if font_size < 8:
            raise ValueError(f"Label too wide to fit 60px box: {label!r}")
        font = ImageFont.truetype(str(font_path), font_size)

    image = Image.new("RGBA", (70, 60), (221, 221, 221, 0))
    draw = ImageDraw.Draw(image)
    box = draw.textbbox((0, 0), label, font=font)
    text_width = box[2] - box[0]
    left = (70 - text_width - 10) // 2
    fill = (221, 85, 51, 255) if selected else (221, 221, 221, 255)
    draw.rectangle((left, 18, left + text_width + 9, 41), fill=fill, outline=(0, 0, 0, 255), width=2)
    draw.text(
        ((70 - text_width) // 2 - box[0], 30 - (box[1] + box[3]) // 2),
        label,
        font=font,
        fill=(0, 0, 0, 255),
    )
    if menu:
        compact = Image.new("RGBA", (76, 40), (221, 221, 221, 0))
        compact.paste(image.crop((0, 10, 70, 50)), (3, 0))
        image = compact

    raw = bytearray()
    for y in range(image.height):
        for x in range(ICON_STRIDE):
            rgba = image.getpixel((x, y)) if x < image.width else (221, 221, 221, 0)
            r, g, b, a = ((value + 8) // 17 for value in rgba)
            raw.extend(struct.pack("<H", (r << 12) | (g << 8) | (b << 4) | a))
    return image.width, image.height, ICON_STRIDE, bytes(raw)


def rgba4444_to_image(raw: bytes, width: int, height: int, stride: int = ICON_STRIDE) -> Image.Image:
    """Decode RGBA4444 pixel bytes back to a PIL RGBA Image cropped to width x height."""
    expected_bytes = stride * height * 2
    if len(raw) != expected_bytes:
        raise ValueError(f"Expected {expected_bytes} raw bytes for {width}x{height} stride={stride}, got {len(raw)}")
    img = Image.new("RGBA", (width, height))
    pixels_out = img.load()
    for y in range(height):
        row_off = y * stride * 2
        for x in range(width):
            px = struct.unpack_from("<H", raw, row_off + x * 2)[0]
            r = ((px >> 12) & 0xF) * 17
            g = ((px >> 8) & 0xF) * 17
            b = ((px >> 4) & 0xF) * 17
            a = (px & 0xF) * 17
            pixels_out[x, y] = (r, g, b, a)
    return img


def build_icon_specs(aspect_ratios: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build ordered list of 18 icon specifications from aspect6_spec.json."""
    specs: list[dict[str, Any]] = []
    kind_defs = (
        ("fn_normal", "icon_fn_normal_id", "icon_fn_normal_slot", False, False, (70, 60)),
        ("fn_selected", "icon_fn_selected_id", "icon_fn_selected_slot", True, False, (70, 60)),
        ("menu_small", "icon_menu_small_id", "icon_menu_small_slot", False, True, (76, 40)),
    )
    for kind, id_key, slot_key, selected, menu, dims in kind_defs:
        for ratio in aspect_ratios:
            slot = int(ratio[slot_key])
            res_id = int(ratio[id_key], 16)
            if (res_id & 0xFFFF) != slot:
                raise ValueError(f"Icon ID/slot mismatch for {ratio['name']} {kind}: {res_id:#x} vs {slot}")
            specs.append(
                {
                    "aspect_id": ratio["id"],
                    "label": ratio["label"],
                    "kind": kind,
                    "id_hex": ratio[id_key],
                    "index": slot,
                    "selected": selected,
                    "menu": menu,
                    "expected_dims": dims,
                }
            )
    return specs


def patch_image_bank(
    before: bytes,
    aspect_ratios: list[dict[str, Any]],
    font_path: Path,
    preserved_indices: tuple[int, ...] = (7838, 7839),
) -> tuple[bytes, list[dict[str, Any]], dict[str, Any]]:
    """Zero-shift insert of 18 aspect-ratio icons into live image_00_32_IPSX.uxc.

    Relocates a single stock icon payload (donor slot 0, 1384 B at offset 86524)
    to EOF by rewriting only its 4-byte relative pointer, freeing 1384 B inside
    the 16-bit word-addressable range [base, base + 4*0xFFFE) to hold all 18 new
    20-byte descriptors (360 B) while leaving all other 3512 existing icons,
    custom looks (130, 7838, 7839), and trailing metadata 100% unshifted.
    """
    specs = build_icon_specs(aspect_ratios)
    count, base, original = parse_uxd_records(before)

    new_indices = {s["index"] for s in specs}
    if new_indices & set(preserved_indices):
        raise ValueError("New icon slots collide with preserved custom look slots")
    for spec in specs:
        idx = spec["index"]
        if not (0 <= idx < count):
            raise ValueError(f"Icon index out of range: {idx} >= {count}")
        if struct.unpack_from("<H", before, 16 + 2 * idx)[0] != 0xFFFF:
            raise ValueError(f"Icon slot {idx:#x} is not empty in input UXD")

    extra = 20 * len(specs)
    by_index_orig = {row["index"]: row for row in original}
    donor_index = 0
    if donor_index in preserved_indices or donor_index in new_indices or donor_index not in by_index_orig:
        raise ValueError(f"Donor slot {donor_index} unavailable")
    donor = by_index_orig[donor_index]
    donor_start = donor["payload"]
    donor_len = donor["bytes"]
    if donor_len < extra or (donor_start % 4) != 0:
        raise ValueError(f"Donor slot {donor_index} unsuitable: start={donor_start:#x} len={donor_len}")
    if (donor_start + extra - base) // 4 >= 0xFFFF:
        raise ValueError("Donor cave exceeds 16-bit UXD descriptor word range")

    after = bytearray(before)
    donor_payload = bytes(before[donor_start : donor_start + donor_len])
    pad4(after)
    donor_new_payload = len(after)
    after.extend(donor_payload)
    pad4(after)

    # Point donor descriptor at its relocated EOF payload, then zero freed payload cave
    struct.pack_into(
        "<I",
        after,
        donor["offset"] + donor["relative_field"],
        donor_new_payload - donor["offset"] - 4,
    )
    after[donor_start : donor_start + donor_len] = b"\x00" * donor_len
    eof_after_shift = len(after)

    icon_records: list[dict[str, Any]] = []
    rendered_raw: dict[int, bytes] = {}
    for i, spec in enumerate(specs):
        width, height, stride, raw = render_aspect_icon(spec["label"], spec["selected"], spec["menu"], font_path)
        if (width, height) != spec["expected_dims"]:
            raise ValueError(f"Rendered size mismatch for {spec['label']} {spec['kind']}: {(width, height)}")
        compressed = encode(raw)
        decoded, blocks = decode(compressed)
        if decoded != raw:
            raise AssertionError(f"LZ4K round-trip mismatch on {spec['label']} {spec['kind']}")

        pad4(after)
        cursor = len(after)
        descriptor = donor_start + 20 * i
        word = (descriptor - base) // 4
        if word >= 0xFFFF or base + 4 * word != descriptor:
            raise ValueError(f"Invalid new descriptor word {word:#x} at {descriptor:#x}")

        idx = spec["index"]
        struct.pack_into("<H", after, 16 + 2 * idx, word)
        struct.pack_into(
            "<IIHHII",
            after,
            descriptor,
            0x1A000000 + idx,
            0xC0000000,
            width,
            height,
            len(compressed),
            cursor - descriptor - 4,
        )
        after.extend(compressed)
        pad4(after)

        rendered_raw[idx] = raw
        icon_records.append(
            {
                "index": idx,
                "index_hex": f"0x{idx:04X}",
                "id_hex": spec["id_hex"],
                "aspect_id": spec["aspect_id"],
                "label": spec["label"],
                "kind": spec["kind"],
                "width": width,
                "height": height,
                "stride": stride,
                "raw_bytes": len(raw),
                "compressed_bytes": len(compressed),
                "descriptor_offset": descriptor,
                "payload_offset": cursor,
                "blocks": blocks,
                "pixels_sha256": sha256_hex(raw),
                "compressed_sha256": sha256_hex(compressed),
            }
        )

    after_bytes = bytes(after)
    if len(after_bytes) % 4 != 0:
        raise AssertionError("Final image UXD length is not 4-byte aligned")

    _, _, updated_rows = parse_uxd_records(after_bytes)
    if len(updated_rows) != len(original) + len(specs):
        raise AssertionError(f"Record count mismatch after patch: {len(updated_rows)} != {len(original) + len(specs)}")
    updated_by_index = {row["index"]: row for row in updated_rows}

    for row in original:
        new_row = updated_by_index[row["index"]]
        for key in ("flags", "width", "height", "bytes"):
            if new_row[key] != row[key]:
                raise AssertionError(f"Existing icon {row['index']} field {key} changed")
        old_pay = before[row["payload"] : row["payload"] + row["bytes"]]
        new_pay = after_bytes[new_row["payload"] : new_row["payload"] + new_row["bytes"]]
        if new_pay != old_pay:
            raise AssertionError(f"Existing icon {row['index']} payload changed")
        if row["index"] != donor_index and new_row["payload"] != row["payload"]:
            raise AssertionError(f"Non-donor icon {row['index']} shifted unexpectedly")

    for rec in icon_records:
        idx = rec["index"]
        new_row = updated_by_index[idx]
        if (new_row["flags"], new_row["width"], new_row["height"], new_row["bytes"]) != (
            0xC0000000,
            rec["width"],
            rec["height"],
            rec["compressed_bytes"],
        ):
            raise AssertionError(f"New icon {idx} descriptor verification failed")
        comp = after_bytes[new_row["payload"] : new_row["payload"] + new_row["bytes"]]
        dec, _ = decode(comp)
        if dec != rendered_raw[idx]:
            raise AssertionError(f"New icon {idx} decoded pixel verification failed")

    in_place_diff = sum(1 for i in range(len(before)) if before[i] != after_bytes[i])
    if in_place_diff > 1536:
        raise AssertionError(f"Expected zero-shift in-place diff <= 1536 B, got {in_place_diff}")

    preserved_info = {}
    for idx in (130, *preserved_indices):
        if idx in updated_by_index:
            r = updated_by_index[idx]
            preserved_info[f"0x{idx:04X}"] = {
                "index": idx,
                "descriptor_offset": r["offset"],
                "payload_offset": r["payload"],
                "bytes": r["bytes"],
                "payload_sha256": sha256_hex(after_bytes[r["payload"] : r["payload"] + r["bytes"]]),
            }

    stats = {
        "zero_shift": True,
        "count": count,
        "base": base,
        "donor_index": donor_index,
        "donor_old_payload": donor_start,
        "donor_new_payload": donor_new_payload,
        "donor_bytes": donor_len,
        "insertion_offset": donor_start,
        "extra_descriptor_bytes": extra,
        "in_place_diff_bytes": in_place_diff,
        "eof_after_shift": eof_after_shift,
        "existing_records": len(original),
        "new_records": len(specs),
        "total_records": len(updated_rows),
        "input_bytes": len(before),
        "output_bytes": len(after_bytes),
        "input_sha256": sha256_hex(before),
        "output_sha256": sha256_hex(after_bytes),
        "preserved_indices": preserved_info,
    }
    return after_bytes, icon_records, stats


def parse_string_uxc(data: bytes) -> tuple[int, int, int, dict[int, tuple[int, int, bytes]]]:
    """Parse a Sony uxc\\x07 string bank into (count, base, id_base, slot->(start,end,raw_with_nul))."""
    if len(data) < 16 or data[:4] != UXC_MAGIC:
        raise ValueError("Invalid UXC string header")
    packed = struct.unpack_from("<I", data, 12)[0]
    count, rem = divmod(packed, 0x1001)
    if rem != 0:
        raise ValueError(f"Invalid UXC string count encoding: {packed:#x}")
    base = align4(16 + 2 * count)
    if base > len(data):
        raise ValueError("Truncated UXC string index table")
    id_base = 0x1E000000 + (struct.unpack_from("<H", data, 10)[0] << 13)
    entries: dict[int, tuple[int, int, bytes]] = {}
    for slot in range(count):
        word = struct.unpack_from("<H", data, 16 + 2 * slot)[0]
        if word == 0xFFFF:
            continue
        start = base + 4 * word
        if start + 4 >= len(data):
            raise ValueError(f"Truncated UXC string record at slot {slot}")
        if struct.unpack_from("<I", data, start)[0] != id_base + slot:
            raise ValueError(f"String key mismatch at slot {slot}")
        terminator = data.find(b"\x00", start + 4)
        if terminator < 0 or align4(terminator + 1) > len(data):
            raise ValueError(f"Unterminated or truncated UXC string record at slot {slot}")
        end = terminator + 1
        entries[slot] = (start, align4(end), data[start:end])
    return count, base, id_base, entries


def patch_string_bank(
    before: bytes,
    aspect_ratios: list[dict[str, Any]],
    preserved_look_slots: tuple[int, ...] = tuple(range(0xB2C, 0xB32)),
) -> tuple[bytes, dict[str, Any]]:
    """Insert the 6 aspect-ratio labels into a string_*.uxc bank with overflow-safe repacking."""
    count, base, id_base, existing = parse_string_uxc(before)
    for look_slot in preserved_look_slots:
        if look_slot not in existing:
            raise ValueError(f"Preserved custom look slot {look_slot} missing in input string UXC")

    new_records: list[tuple[int, bytes, bytes]] = []
    for ratio in aspect_ratios:
        slot = int(ratio["string_slot"])
        rid = int(ratio["string_id"], 16)
        if not (0 <= slot < count):
            raise ValueError(f"String slot {slot} out of range (count={count})")
        if (rid & 0xFFFF) - (id_base & 0xFFFF) != slot:
            raise ValueError(f"String ID/slot mismatch: {rid:#x} vs slot {slot}")
        if slot in existing:
            raise ValueError(f"Target string slot {slot} ({rid:#x}) is already occupied")
        key = id_base + slot
        raw_with_nul = struct.pack("<I", key) + ratio["label"].encode("ascii") + b"\x00"
        padded = raw_with_nul + bytes((-len(raw_with_nul)) % 4)
        new_records.append((slot, raw_with_nul, padded))

    new_slots = {slot for slot, _, _ in new_records}
    padded_before_len = align4(len(before))
    last_append_start = padded_before_len + sum(len(p) for _, _, p in new_records[:-1])
    needs_repack = ((len(before) - base) // 4 >= 0xFFFF) or ((last_append_start - base) // 4 >= 0xFFFF)

    if needs_repack:
        all_records = [
            (slot, before[start:aligned_end]) for slot, (start, aligned_end, _) in existing.items()
        ] + [(slot, padded) for slot, _, padded in new_records]
        all_records.sort(key=lambda item: len(item[1]))
        after = bytearray(before[:base])
        for slot, rec in all_records:
            word = (len(after) - base) // 4
            if word >= 0xFFFF:
                raise ValueError(f"Repacked string bank still exceeds 16-bit word offset at slot {slot}: {word:#x}")
            struct.pack_into("<H", after, 16 + 2 * slot, word)
            after.extend(rec)
    else:
        after = bytearray(before)
        pad4(after)
        for slot, _, padded in new_records:
            word = (len(after) - base) // 4
            if word >= 0xFFFF:
                raise ValueError(f"Appended string offset exceeds 16-bit word limit at slot {slot}: {word:#x}")
            struct.pack_into("<H", after, 16 + 2 * slot, word)
            after.extend(padded)

    after_bytes = bytes(after)
    if len(after_bytes) % 4 != 0:
        raise AssertionError("Patched string UXC length is not 4-byte aligned")

    _, _, _, updated = parse_string_uxc(after_bytes)
    for slot, (_, _, raw_with_nul) in existing.items():
        if slot not in updated or updated[slot][2] != raw_with_nul:
            raise AssertionError(f"Existing string slot {slot} was modified")
    for slot, raw_with_nul, _ in new_records:
        if slot not in updated or updated[slot][2] != raw_with_nul:
            raise AssertionError(f"New string slot {slot} verification failed")
    if len(updated) != len(existing) + len(new_records):
        raise AssertionError("Unexpected string record count after patch")
    for slot in range(count):
        if slot not in existing and slot not in new_slots:
            if struct.unpack_from("<H", after_bytes, 16 + 2 * slot)[0] != 0xFFFF:
                raise AssertionError(f"Unexpected non-empty slot {slot}")

    max_word = max(
        struct.unpack_from("<H", after_bytes, 16 + 2 * slot)[0]
        for slot in updated
    )
    info = {
        "count": count,
        "existing_populated": len(existing),
        "new_populated": len(new_records),
        "total_populated": len(updated),
        "repacked": needs_repack,
        "max_word": max_word,
        "input_bytes": len(before),
        "output_bytes": len(after_bytes),
        "input_sha256": sha256_hex(before),
        "output_sha256": sha256_hex(after_bytes),
    }
    return after_bytes, info


def build_preview_sheet(
    patched_image_uxc: bytes,
    aspect_ratios: list[dict[str, Any]],
    out_png: Path,
    font_path: Path,
) -> dict[str, Any]:
    """Decode all 18 newly written icons from patched image UXD and draw a contact sheet PNG."""
    _, _, rows = parse_uxd_records(patched_image_uxc)
    by_idx = {r["index"]: r for r in rows}

    scale = 3
    col_w = 280
    row_h = 220
    header_h = 72
    width = 160 + col_w * 3
    height = header_h + row_h * len(aspect_ratios) + 20

    sheet = Image.new("RGBA", (width, height), (28, 30, 34, 255))
    draw = ImageDraw.Draw(sheet)
    title_font = ImageFont.truetype(str(font_path), 20)
    label_font = ImageFont.truetype(str(font_path), 16)
    small_font = ImageFont.truetype(str(font_path), 13)

    draw.text(
        (20, 16),
        "A7C II (ILCE-7CM2 2.01) Custom Aspect Ratio Icons (Decoded from image_00_32_IPSX.uxc)",
        font=title_font,
        fill=(240, 240, 240, 255),
    )
    columns = (
        ("Fn Normal (70x60)", "icon_fn_normal_slot", "icon_fn_normal_id"),
        ("Fn Selected (70x60, #DD5533)", "icon_fn_selected_slot", "icon_fn_selected_id"),
        ("Menu Small (76x40)", "icon_menu_small_slot", "icon_menu_small_id"),
    )
    for col_i, (col_title, _, _) in enumerate(columns):
        draw.text((160 + col_i * col_w + 10, 48), col_title, font=label_font, fill=(190, 210, 230, 255))

    def make_checker(w: int, h: int, cell: int = 8) -> Image.Image:
        bg = Image.new("RGBA", (w, h))
        px = bg.load()
        for yy in range(h):
            for xx in range(w):
                c = (84, 88, 96, 255) if ((xx // cell + yy // cell) % 2 == 0) else (62, 66, 74, 255)
                px[xx, yy] = c
        return bg

    for row_i, ratio in enumerate(aspect_ratios):
        y0 = header_h + row_i * row_h
        draw.text((20, y0 + 70), ratio["label"], font=title_font, fill=(255, 255, 255, 255))
        draw.text((20, y0 + 98), f"id={ratio['id']} wire={ratio['wire']}", font=small_font, fill=(180, 185, 195, 255))
        draw.text((20, y0 + 116), f"str={ratio['string_id']}", font=small_font, fill=(180, 185, 195, 255))

        for col_i, (_, slot_key, id_key) in enumerate(columns):
            idx = int(ratio[slot_key])
            r = by_idx[idx]
            raw, _ = decode(patched_image_uxc[r["payload"] : r["payload"] + r["bytes"]])
            icon_img = rgba4444_to_image(raw, r["width"], r["height"], ICON_STRIDE)
            scaled = icon_img.resize((r["width"] * scale, r["height"] * scale), Image.Resampling.NEAREST)

            x0 = 160 + col_i * col_w + 10
            checker = make_checker(scaled.width, scaled.height)
            checker.alpha_composite(scaled)
            sheet.paste(checker, (x0, y0 + 8))
            draw.rectangle(
                (x0 - 1, y0 + 7, x0 + scaled.width, y0 + 8 + scaled.height),
                outline=(120, 128, 140, 255),
                width=1,
            )
            draw.text(
                (x0, y0 + 14 + scaled.height),
                f"{ratio[id_key]} (slot {idx}) {r['width']}x{r['height']} {r['bytes']}B",
                font=small_font,
                fill=(210, 215, 225, 255),
            )

    out_png.parent.mkdir(parents=True, exist_ok=True)
    encoded = BytesIO()
    sheet.save(encoded, format="PNG")
    png_bytes = encoded.getvalue()
    write_output(out_png, png_bytes)
    return {
        "path": out_png.name,
        "width": sheet.width,
        "height": sheet.height,
        "bytes": len(png_bytes),
        "sha256": sha256_hex(png_bytes),
    }


def build_all(
    spec_path: Path = SPEC_PATH,
    out_dir: Path = DEFAULT_OUT_DIR,
) -> dict[str, Any]:
    """Run full offline resource build from live baseline inputs into aspect6/resources/out/."""
    spec = load_spec(spec_path)
    live_dir = Path(spec["paths"]["live_baseline_dir"])
    font_path = Path(spec["paths"]["arial_bold_font"])
    aspect_ratios = spec["aspect_ratios"]

    img_in_path = live_dir / "image_00_32_IPSX.uxc"
    img_before = img_in_path.read_bytes()
    expected_img = spec["live_baseline_hashes"]["/usr/share/app/image_00_32_IPSX.uxc"]
    if len(img_before) != expected_img["size"] or sha256_hex(img_before) != expected_img["sha256"]:
        raise ValueError("Live image_00_32_IPSX.uxc baseline hash/size mismatch")

    gate1 = json.loads((live_dir.parent / "gate1_manifest.json").read_text(encoding="utf-8"))
    table = gate1["phase_a_backups"]["uxc_files"]
    validate_language_table(spec, table)
    string_files = sorted((live_dir / "uxc").glob("string_*.uxc"))
    if {p.name for p in string_files} != set(table):
        raise ValueError("Unexpected private baseline language filenames")
    banks = {}
    for src in string_files:
        record = table[src.name]
        with src.open("rb") as stream:
            data = stream.read(record["bytes"] + 1)
        if len(data) != record["bytes"] or sha256_hex(data) != record["sha256"]:
            raise ValueError(f"Unrecognized language file preimage: {src.name}")
        banks[src.name] = data

    if out_dir.resolve().is_relative_to(live_dir.resolve()):
        raise ValueError("Resource output overlaps its read-only baseline")
    check_output(out_dir, directory=True)
    check_output(out_dir / "uxc", directory=True)
    outputs = [out_dir / name for name in ("image_00_32_IPSX.uxc", "icons_preview_sheet.png", "resources_manifest.json")]
    outputs.extend(out_dir / "uxc" / name for name in banks)
    for path in outputs:
        check_output(path)
    out_dir.mkdir(parents=True, exist_ok=True)
    uxc_out_dir = out_dir / "uxc"
    uxc_out_dir.mkdir(parents=True, exist_ok=True)

    img_after, icon_records, img_stats = patch_image_bank(img_before, aspect_ratios, font_path)
    img_out_path = out_dir / "image_00_32_IPSX.uxc"
    write_output(img_out_path, img_after)

    preview_info = build_preview_sheet(img_after, aspect_ratios, out_dir / "icons_preview_sheet.png", font_path)

    string_manifest: dict[str, Any] = {}
    repacked_count = 0
    for name, data in banks.items():
        patched_bytes, info = patch_string_bank(data, aspect_ratios)
        write_output(uxc_out_dir / name, patched_bytes)
        if info["repacked"]:
            repacked_count += 1
        string_manifest[name] = info

    # Record English custom look sample from output to prove preservation
    en_out = (uxc_out_dir / "string_english_horizontal.uxc").read_bytes()
    _, _, en_id_base, en_entries = parse_string_uxc(en_out)
    preserved_looks_sample = {
        f"0x{en_id_base + slot:08X}": en_entries[slot][2][4:-1].decode("utf8")
        for slot in range(0xB2C, 0xB32)
    }

    manifest = {
        "schema": "a7c2_aspect6_resources_manifest_v1",
        "live_baseline_dir": live_dir.name,
        "font_path": font_path.name,
        "aspect_ratios": [
            {
                "id": r["id"],
                "label": r["label"],
                "string_id": r["string_id"],
                "string_slot": r["string_slot"],
                "icon_fn_normal_id": r["icon_fn_normal_id"],
                "icon_fn_selected_id": r["icon_fn_selected_id"],
                "icon_menu_small_id": r["icon_menu_small_id"],
            }
            for r in aspect_ratios
        ],
        "image_00_32_IPSX": {
            "output_path": img_out_path.name,
            **img_stats,
        },
        "icons": icon_records,
        "preview_sheet": preview_info,
        "string_uxc": {
            "file_count": len(string_files),
            "repacked_files": repacked_count,
            "string_slots_inserted": [
                {"slot": r["string_slot"], "id": r["string_id"], "label": r["label"]}
                for r in aspect_ratios
            ],
            "files": string_manifest,
        },
        "preserved_custom_looks": {
            "string_range": spec["preserved_custom_looks"]["string_uxc_range"],
            "english_samples": preserved_looks_sample,
            "image_indices": spec["preserved_custom_looks"]["image_uxc_new_indices"],
            "image_records": img_stats["preserved_indices"],
        },
        "verification": {
            "existing_icons_verified": img_stats["existing_records"],
            "new_icons_verified": img_stats["new_records"],
            "string_files_verified": len(string_files),
            "existing_string_slots_per_file": 2866,
            "all_6_custom_looks_preserved": True,
        },
    }

    manifest_path = out_dir / "resources_manifest.json"
    write_output(manifest_path, json.dumps(manifest, indent=2) + "\n")
    return manifest


def main() -> None:
    manifest = build_all()
    print(
        json.dumps(
            {
                "image_out_bytes": manifest["image_00_32_IPSX"]["output_bytes"],
                "image_out_sha256": manifest["image_00_32_IPSX"]["output_sha256"],
                "icons_added": manifest["image_00_32_IPSX"]["new_records"],
                "existing_icons_preserved": manifest["image_00_32_IPSX"]["existing_records"],
                "string_files": manifest["string_uxc"]["file_count"],
                "repacked_string_files": manifest["string_uxc"]["repacked_files"],
                "preview_sheet": manifest["preview_sheet"]["path"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    main()
