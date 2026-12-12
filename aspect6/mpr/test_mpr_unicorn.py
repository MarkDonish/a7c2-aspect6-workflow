#!/usr/bin/env python3
"""Unicorn ARM64 emulation test suite for patched Sony A7C II 2.01 libmpr.so.

Verifies:
1. re_verify_mpr.py and build_mpr.py succeed, producing aspect6/mpr/out/libmpr.so
   with +0 B size delta (3,528,576 B) and < 1 KiB diff bytes.
2. Hook A (0x26e898 -> 0x26e89c):
   - Emulates all 18 custom aspect dimensions (plus portrait-rotated and fallback scan).
   - Verifies SOF0 width/height copied into x0 + 0x10b4 at +0x5c/+0x60.
   - Verifies [x1, #0] redirected to x0 + 0x10b4.
   - Verifies original exif_src uncorrupted and surrounding libstill fields untouched.
   - Verifies sp decremented by 0xc00 and x0..x7, x19..x30 preserved.
   - Verifies safe fallback when no SOF0 is present or pointers/sizes are invalid.
3. Hook B (0x26d6d4 -> 0x26d6d8):
   - Emulates all 18 landscape custom dimension pairs -> b_aspectValid=1, aspect=0, w0=2.
   - Emulates all 18 portrait-rotated custom dimension pairs -> b_aspectValid=1, aspect=0, w0=2.
   - Emulates non-custom dimension pairs -> b_aspectValid stays 0, w0=2.
   - Emulates already-valid stock pairs (b_aspectValid=1, aspect=2) -> untouched, w0=2.
   - Emulates null/invalid metadata guards -> untouched, w0=2.
"""
from __future__ import annotations

import json
from pathlib import Path
import struct

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X22,
    UC_ARM64_REG_X23,
    UC_ARM64_REG_X24,
    UC_ARM64_REG_X25,
    UC_ARM64_REG_X26,
    UC_ARM64_REG_X27,
    UC_ARM64_REG_X28,
    UC_ARM64_REG_X29,
    UC_ARM64_REG_X30,
)

import build_mpr
import re_verify_mpr

MPR_DIR = Path(__file__).resolve().parent
WORKSPACE = MPR_DIR.parents[1]
SPEC_PATH = WORKSPACE / "aspect6/config/aspect6_spec.json"
OUT_SO = MPR_DIR / "out/libmpr.so"
OUT_MANIFEST = MPR_DIR / "out/mpr_patch_manifest.json"

HOOK_A_PATCH_VA = 0x26E898
HOOK_A_RESUME_VA = 0x26E89C
HOOK_B_PATCH_VA = 0x26D6D4
HOOK_B_RESUME_VA = 0x26D6D8

# Memory layout for Unicorn emulation
RX_MAP_BASE = 0x00000000
RX_MAP_SIZE = 0x00300000  # Covers PT_LOAD[0] including cave at 0x2e4540..0x2e5000
DATA_MAP_BASE = 0x10000000
DATA_MAP_SIZE = 0x00100000
STACK_MAP_BASE = 0x70000000
STACK_MAP_SIZE = 0x00020000
INITIAL_SP = STACK_MAP_BASE + STACK_MAP_SIZE - 0x1000

LIBSTILL_ADDR = DATA_MAP_BASE + 0x10000
ADD_IF_ADDR = LIBSTILL_ADDR + 0x8
EXIF_SRC_ADDR = DATA_MAP_BASE + 0x20000
JPEG_BUF_ADDR = DATA_MAP_BASE + 0x30000
GET_IF_ADDR = DATA_MAP_BASE + 0x40000
CAM_META_ADDR = DATA_MAP_BASE + 0x50000

SPEC_18_PAIRS: list[tuple[int, int]] = [
    tuple(pair) for pair in json.loads(SPEC_PATH.read_text(encoding="utf-8"))["all_18_size_pairs"]
]


@pytest.fixture(scope="session")
def patched_mpr_bytes() -> bytes:
    assert re_verify_mpr.main() == 0
    manifest = build_mpr.build()
    assert manifest["output_binary"]["size"] == 3528576
    assert manifest["output_binary"]["size_delta"] == 0
    assert 0 < manifest["output_binary"]["diff_byte_count"] < 1024
    data = OUT_SO.read_bytes()
    assert len(data) == 3528576
    return data


def make_jpeg_with_sof0(width: int, height: int, include_app1_and_dqt: bool = True) -> bytes:
    """Constructs a valid JPEG header containing SOI, optional APP1/DQT, and SOF0."""
    sof0_payload = struct.pack(
        ">HBHHBBBBB",
        17,  # Ls = 17 bytes (3-component YCbCr SOF0)
        8,   # P = 8-bit sample precision
        height,
        width,
        3,   # Nf = 3 components
        1, 0x22, 0,
        2,
    ) + bytes([0x11, 1, 3, 0x11, 1])
    sof0_segment = b"\xff\xc0" + sof0_payload
    if not include_app1_and_dqt:
        return b"\x00\x00\x00\x00" + sof0_segment + b"\xff\xd9"
    app1 = b"\xff\xe1\x00\x10Exif\x00\x00II*\x00\x08\x00\x00\x00"
    dqt = b"\xff\xdb\x00\x43\x00" + bytes(range(1, 65))
    return b"\xff\xd8" + app1 + dqt + sof0_segment + b"\xff\xda\x00\x0c" + b"\x00" * 16 + b"\xff\xd9"


def make_exif_src_template(orig_w: int = 7008, orig_h: int = 4672) -> bytes:
    buf = bytearray((i * 37 + 0x5A) & 0xFF for i in range(0xBC))
    struct.pack_into("<II", buf, 0x5C, orig_w, orig_h)
    return bytes(buf)


def init_uc_for_mpr(mpr_bytes: bytes) -> Uc:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(RX_MAP_BASE, RX_MAP_SIZE)
    uc.mem_map(DATA_MAP_BASE, DATA_MAP_SIZE)
    uc.mem_map(STACK_MAP_BASE, STACK_MAP_SIZE)
    # Map PT_LOAD[0] (including cave up to 0x2e5000)
    uc.mem_write(RX_MAP_BASE, mpr_bytes[:0x2E5000])
    uc.reg_write(UC_ARM64_REG_SP, INITIAL_SP)
    return uc


def test_build_and_manifest_invariants(patched_mpr_bytes: bytes) -> None:
    manifest = json.loads(OUT_MANIFEST.read_text(encoding="utf-8"))
    assert len(patched_mpr_bytes) == 3528576
    assert manifest["output_binary"]["size"] == 3528576
    assert manifest["output_binary"]["size_delta"] == 0
    assert manifest["output_binary"]["diff_byte_count"] < 1024
    assert len(SPEC_18_PAIRS) == 18


@pytest.mark.parametrize(
    ("width", "height", "fill"),
    [(width, height, False) for width, height in SPEC_18_PAIRS]
    + [pytest.param(7008, 2472, True, id="marker-fill")],
)
def test_hook_a_sof0_sync_all_18_dimensions(
    patched_mpr_bytes: bytes, width: int, height: int, fill: bool
) -> None:
    uc = init_uc_for_mpr(patched_mpr_bytes)

    exif_template = make_exif_src_template(orig_w=7008, orig_h=4672)
    jpeg_stream = make_jpeg_with_sof0(width, height, include_app1_and_dqt=True)
    if fill:
        jpeg_stream = jpeg_stream.replace(b"\xff\xc0", b"\xff\xff\xc0", 1)

    # Sentinel bytes around libstill+0x10b4..0x1170 to prove no out-of-bounds writes
    sentinel_pre = b"\xaa\xbb\xcc\xdd"
    sentinel_post = b"\x11\x22\x33\x44"
    uc.mem_write(LIBSTILL_ADDR + 0x10B0, sentinel_pre)
    uc.mem_write(LIBSTILL_ADDR + 0x1170, sentinel_post)

    # Write original exif_src and main JPEG buffer
    uc.mem_write(EXIF_SRC_ADDR, exif_template)
    uc.mem_write(JPEG_BUF_ADDR, jpeg_stream)

    # Populate add_if_t at x1 = LIBSTILL_ADDR + 8:
    #   +0x000: exif_src_area_ptr
    #   +0x150: uint32_t main_jpeg_size
    #   +0x158: uint8_t *main_jpeg_ptr
    uc.mem_write(ADD_IF_ADDR + 0x0, struct.pack("<Q", EXIF_SRC_ADDR))
    uc.mem_write(ADD_IF_ADDR + 0x150, struct.pack("<I", len(jpeg_stream)))
    uc.mem_write(ADD_IF_ADDR + 0x158, struct.pack("<Q", JPEG_BUF_ADDR))

    # Populate caller/callee registers to verify preservation
    reg_seeds = {
        UC_ARM64_REG_X0: LIBSTILL_ADDR,
        UC_ARM64_REG_X1: ADD_IF_ADDR,
        UC_ARM64_REG_X2: 0x22220002,
        UC_ARM64_REG_X3: 0x33330003,
        UC_ARM64_REG_X4: 0x44440004,
        UC_ARM64_REG_X5: 0x55550005,
        UC_ARM64_REG_X6: 0x66660006,
        UC_ARM64_REG_X7: 0x77770007,
        UC_ARM64_REG_X19: 0x19190019,
        UC_ARM64_REG_X20: 0x20200020,
        UC_ARM64_REG_X21: 0x21210021,
        UC_ARM64_REG_X22: 0x22220022,
        UC_ARM64_REG_X23: 0x23230023,
        UC_ARM64_REG_X24: 0x24240024,
        UC_ARM64_REG_X25: 0x25250025,
        UC_ARM64_REG_X26: 0x26260026,
        UC_ARM64_REG_X27: 0x27270027,
        UC_ARM64_REG_X28: 0x28280028,
        UC_ARM64_REG_X29: 0x29290029,
        UC_ARM64_REG_X30: 0x30300030,
        UC_ARM64_REG_NZCV: 0x60000000,
    }
    for reg, val in reg_seeds.items():
        uc.reg_write(reg, val)

    uc.emu_start(HOOK_A_PATCH_VA, HOOK_A_RESUME_VA, count=2000)

    assert uc.reg_read(UC_ARM64_REG_PC) == HOOK_A_RESUME_VA
    assert uc.reg_read(UC_ARM64_REG_SP) == INITIAL_SP - 0xC00
    for reg, val in reg_seeds.items():
        assert uc.reg_read(reg) == val, f"Register {reg} modified"

    # [x1, #0] must be redirected to x0 + 0x10b4
    redirected_ptr = struct.unpack("<Q", uc.mem_read(ADD_IF_ADDR, 8))[0]
    expected_dst = LIBSTILL_ADDR + 0x10B4
    assert redirected_ptr == expected_dst

    # Original exif_src must be completely uncorrupted
    assert bytes(uc.mem_read(EXIF_SRC_ADDR, 0xBC)) == exif_template

    # Scratch exif_src at x0 + 0x10b4 must match template except +0x5c=width, +0x60=height
    copied_exif = bytes(uc.mem_read(expected_dst, 0xBC))
    assert copied_exif[:0x5C] == exif_template[:0x5C]
    assert copied_exif[0x64:] == exif_template[0x64:]
    new_w, new_h = struct.unpack_from("<II", copied_exif, 0x5C)
    assert (new_w, new_h) == (width, height)

    # Sentinels before 0x10b4 and after 0x1170 must be untouched
    assert bytes(uc.mem_read(LIBSTILL_ADDR + 0x10B0, 4)) == sentinel_pre
    assert bytes(uc.mem_read(LIBSTILL_ADDR + 0x1170, 4)) == sentinel_post


def test_hook_a_raw_sof0_fallback_scan_and_safe_no_sof0(patched_mpr_bytes: bytes) -> None:
    exif_template = make_exif_src_template(orig_w=7008, orig_h=4672)

    # 1. Buffer without valid JPEG SOI (FF D8) or DQT (FF DB) -> safe no-op (no loose raw scan)
    uc = init_uc_for_mpr(patched_mpr_bytes)
    raw_sof0 = make_jpeg_with_sof0(2472, 7008, include_app1_and_dqt=False)
    uc.mem_write(EXIF_SRC_ADDR, exif_template)
    uc.mem_write(JPEG_BUF_ADDR, raw_sof0)
    uc.mem_write(ADD_IF_ADDR + 0x0, struct.pack("<Q", EXIF_SRC_ADDR))
    uc.mem_write(ADD_IF_ADDR + 0x150, struct.pack("<I", len(raw_sof0)))
    uc.mem_write(ADD_IF_ADDR + 0x158, struct.pack("<Q", JPEG_BUF_ADDR))
    uc.reg_write(UC_ARM64_REG_X0, LIBSTILL_ADDR)
    uc.reg_write(UC_ARM64_REG_X1, ADD_IF_ADDR)

    uc.emu_start(HOOK_A_PATCH_VA, HOOK_A_RESUME_VA, count=2000)
    assert uc.reg_read(UC_ARM64_REG_SP) == INITIAL_SP - 0xC00
    assert struct.unpack("<Q", uc.mem_read(ADD_IF_ADDR, 8))[0] == EXIF_SRC_ADDR
    assert bytes(uc.mem_read(LIBSTILL_ADDR + 0x10B4, 0xBC)) == b"\x00" * 0xBC

    # 2. Buffer with NO SOF0 marker -> safe no-op, [x1, #0] and x0 + 0x10b4 untouched
    uc_no_sof = init_uc_for_mpr(patched_mpr_bytes)
    no_sof_stream = b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00II*\x00\x08\x00\x00\x00\xff\xd9" + b"\x00" * 32
    uc_no_sof.mem_write(EXIF_SRC_ADDR, exif_template)
    uc_no_sof.mem_write(JPEG_BUF_ADDR, no_sof_stream)
    uc_no_sof.mem_write(ADD_IF_ADDR + 0x0, struct.pack("<Q", EXIF_SRC_ADDR))
    uc_no_sof.mem_write(ADD_IF_ADDR + 0x150, struct.pack("<I", len(no_sof_stream)))
    uc_no_sof.mem_write(ADD_IF_ADDR + 0x158, struct.pack("<Q", JPEG_BUF_ADDR))
    uc_no_sof.reg_write(UC_ARM64_REG_X0, LIBSTILL_ADDR)
    uc_no_sof.reg_write(UC_ARM64_REG_X1, ADD_IF_ADDR)

    uc_no_sof.emu_start(HOOK_A_PATCH_VA, HOOK_A_RESUME_VA, count=5000)
    assert uc_no_sof.reg_read(UC_ARM64_REG_SP) == INITIAL_SP - 0xC00
    assert struct.unpack("<Q", uc_no_sof.mem_read(ADD_IF_ADDR, 8))[0] == EXIF_SRC_ADDR
    assert bytes(uc_no_sof.mem_read(LIBSTILL_ADDR + 0x10B4, 0xBC)) == b"\x00" * 0xBC

    # 3. Stock 3:2 equal dimensions (7008x4672) -> safe early-exit leaving [x1, #0] & x0+0x10b4 untouched
    uc_eq = init_uc_for_mpr(patched_mpr_bytes)
    eq_stream = make_jpeg_with_sof0(7008, 4672, include_app1_and_dqt=True)
    uc_eq.mem_write(EXIF_SRC_ADDR, exif_template)
    uc_eq.mem_write(JPEG_BUF_ADDR, eq_stream)
    uc_eq.mem_write(ADD_IF_ADDR + 0x0, struct.pack("<Q", EXIF_SRC_ADDR))
    uc_eq.mem_write(ADD_IF_ADDR + 0x150, struct.pack("<I", len(eq_stream)))
    uc_eq.mem_write(ADD_IF_ADDR + 0x158, struct.pack("<Q", JPEG_BUF_ADDR))
    uc_eq.reg_write(UC_ARM64_REG_X0, LIBSTILL_ADDR)
    uc_eq.reg_write(UC_ARM64_REG_X1, ADD_IF_ADDR)

    uc_eq.emu_start(HOOK_A_PATCH_VA, HOOK_A_RESUME_VA, count=5000)
    assert uc_eq.reg_read(UC_ARM64_REG_SP) == INITIAL_SP - 0xC00
    assert struct.unpack("<Q", uc_eq.mem_read(ADD_IF_ADDR, 8))[0] == EXIF_SRC_ADDR
    assert bytes(uc_eq.mem_read(LIBSTILL_ADDR + 0x10B4, 0xBC)) == b"\x00" * 0xBC

    # 4. External add_if_t (x1 != x0 + 8) -> safe no-op even with custom SOF0
    uc_ext = init_uc_for_mpr(patched_mpr_bytes)
    ext_if = ADD_IF_ADDR + 0x400
    cust_stream = make_jpeg_with_sof0(7008, 2984, include_app1_and_dqt=True)
    uc_ext.mem_write(EXIF_SRC_ADDR, exif_template)
    uc_ext.mem_write(JPEG_BUF_ADDR, cust_stream)
    uc_ext.mem_write(ext_if + 0x0, struct.pack("<Q", EXIF_SRC_ADDR))
    uc_ext.mem_write(ext_if + 0x150, struct.pack("<I", len(cust_stream)))
    uc_ext.mem_write(ext_if + 0x158, struct.pack("<Q", JPEG_BUF_ADDR))
    uc_ext.reg_write(UC_ARM64_REG_X0, LIBSTILL_ADDR)
    uc_ext.reg_write(UC_ARM64_REG_X1, ext_if)

    uc_ext.emu_start(HOOK_A_PATCH_VA, HOOK_A_RESUME_VA, count=5000)
    assert uc_ext.reg_read(UC_ARM64_REG_SP) == INITIAL_SP - 0xC00
    assert struct.unpack("<Q", uc_ext.mem_read(ext_if, 8))[0] == EXIF_SRC_ADDR
    assert bytes(uc_ext.mem_read(LIBSTILL_ADDR + 0x10B4, 0xBC)) == b"\x00" * 0xBC


def run_hook_b_case(
    patched_mpr_bytes: bytes,
    width: int,
    height: int,
    b_main_valid: int = 1,
    b_aspect_valid: int = 0,
    initial_aspect: int = 0xDEADBEEF,
) -> tuple[int, int, int, int, int]:
    uc = init_uc_for_mpr(patched_mpr_bytes)
    uc.mem_write(GET_IF_ADDR + 0x8, struct.pack("<Q", CAM_META_ADDR))
    uc.mem_write(CAM_META_ADDR + 0x0, struct.pack("<B", b_main_valid))
    uc.mem_write(CAM_META_ADDR + 0x4, struct.pack("<II", width, height))
    uc.mem_write(CAM_META_ADDR + 0xC, struct.pack("<B", b_aspect_valid))
    uc.mem_write(CAM_META_ADDR + 0x10, struct.pack("<I", initial_aspect))

    uc.reg_write(UC_ARM64_REG_X19, GET_IF_ADDR)
    uc.reg_write(UC_ARM64_REG_W0, 0x99)

    uc.emu_start(HOOK_B_PATCH_VA, HOOK_B_RESUME_VA, count=500)

    assert uc.reg_read(UC_ARM64_REG_PC) == HOOK_B_RESUME_VA
    w0 = uc.reg_read(UC_ARM64_REG_W0)
    out_w, out_h = struct.unpack("<II", uc.mem_read(CAM_META_ADDR + 0x4, 8))
    out_aspect_valid = uc.mem_read(CAM_META_ADDR + 0xC, 1)[0]
    out_aspect = struct.unpack("<I", uc.mem_read(CAM_META_ADDR + 0x10, 4))[0]
    return w0, out_aspect_valid, out_aspect, out_w, out_h


@pytest.mark.parametrize("width,height", SPEC_18_PAIRS)
def test_hook_b_all_18_landscape_pairs(patched_mpr_bytes: bytes, width: int, height: int) -> None:
    w0, aspect_valid, aspect, out_w, out_h = run_hook_b_case(
        patched_mpr_bytes, width, height, b_main_valid=1, b_aspect_valid=0, initial_aspect=0xCAFEBABE
    )
    assert w0 == 2
    assert aspect_valid == 1
    assert aspect == 0
    assert (out_w, out_h) == (width, height)


@pytest.mark.parametrize("width,height", SPEC_18_PAIRS)
def test_hook_b_all_18_portrait_rotated_pairs(patched_mpr_bytes: bytes, width: int, height: int) -> None:
    w0, aspect_valid, aspect, out_w, out_h = run_hook_b_case(
        patched_mpr_bytes, height, width, b_main_valid=1, b_aspect_valid=0, initial_aspect=0xCAFEBABE
    )
    assert w0 == 2
    assert aspect_valid == 1
    assert aspect == 0
    assert (out_w, out_h) == (height, width)


@pytest.mark.parametrize(
    "width,height",
    [
        (7008, 4672),  # Stock 3:2 L
        (4672, 7008),  # Stock 3:2 L portrait
        (7008, 3944),  # Stock 16:9 L
        (6240, 4672),  # Stock 4:3 L
        (4672, 4672),  # Stock 1:1 L
        (4000, 3000),  # Non-custom 4:3
        (2721, 2336),  # Off-by-one from custom 2720x2336
        (7008, 2470),  # Off-by-two from custom 7008x2472
        (0, 0),
    ],
)
def test_hook_b_non_custom_pairs_untouched(patched_mpr_bytes: bytes, width: int, height: int) -> None:
    w0, aspect_valid, aspect, out_w, out_h = run_hook_b_case(
        patched_mpr_bytes, width, height, b_main_valid=1, b_aspect_valid=0, initial_aspect=0x12345678
    )
    assert w0 == 2
    assert aspect_valid == 0
    assert aspect == 0x12345678
    assert (out_w, out_h) == (width, height)


@pytest.mark.parametrize(
    "width,height,stock_aspect",
    [
        (7008, 3944, 2),  # Already-valid stock 16:9 (aspect=2)
        (6240, 4672, 1),  # Already-valid stock 4:3 (aspect=1)
        (4672, 4672, 3),  # Already-valid stock 1:1 (aspect=3)
        (5840, 4672, 5),  # Already-valid 5:4 (b_aspectValid=1, aspect=5 must remain untouched)
        (7008, 3000, 9),  # Already-valid 21:9 (b_aspectValid=1, aspect=9 must remain untouched)
    ],
)
def test_hook_b_already_valid_stock_pairs_untouched(
    patched_mpr_bytes: bytes, width: int, height: int, stock_aspect: int
) -> None:
    w0, aspect_valid, aspect, out_w, out_h = run_hook_b_case(
        patched_mpr_bytes, width, height, b_main_valid=1, b_aspect_valid=1, initial_aspect=stock_aspect
    )
    assert w0 == 2
    assert aspect_valid == 1
    assert aspect == stock_aspect
    assert (out_w, out_h) == (width, height)


def test_hook_b_invalid_metadata_guards(patched_mpr_bytes: bytes) -> None:
    # 1. b_mainPixelValid == 0 even with custom dimensions -> untouched
    w0, aspect_valid, aspect, _, _ = run_hook_b_case(
        patched_mpr_bytes, 7008, 2472, b_main_valid=0, b_aspect_valid=0, initial_aspect=0x77777777
    )
    assert w0 == 2
    assert aspect_valid == 0
    assert aspect == 0x77777777

    # 2. x19 == 0 -> safe fallback with w0 = 2
    uc = init_uc_for_mpr(patched_mpr_bytes)
    uc.reg_write(UC_ARM64_REG_X19, 0)
    uc.reg_write(UC_ARM64_REG_W0, 0)
    uc.emu_start(HOOK_B_PATCH_VA, HOOK_B_RESUME_VA, count=100)
    assert uc.reg_read(UC_ARM64_REG_W0) == 2
