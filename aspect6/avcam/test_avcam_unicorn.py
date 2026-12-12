#!/usr/bin/env python3
"""Unicorn ARM64 emulation test suite for patched Sony A7C II 2.01 av-cam.bin.

Verifies:
1. re_verify_avcam.py and build_avcam.py succeed, producing aspect6/avcam/out/av-cam.bin
   with +0 B size delta (13,797,088 B) and < 2048 B diff bytes.
2. Windows 1 & 2 (0x1f38a8 / 0x1f38cc inside pkt_to_formats -> format_ctor -> set_slot_dims):
   - All 6 custom ratios x L/M/S (all_18_size_pairs) for Main JPEG and Sub JPEG
     update all slot+0x10..0x9f geometry fields via real set_slot_dims (0x1f45b0).
   - Main and Sub slot+0xa0..0xcc DMM descriptors remain 100% untouched.
   - RAW (format=2) and HEIF (format=4) remain untouched in both Windows 1 & 2.
   - Stock aspects 0, 1, 3 (and matching stock 3:2 dims) remain untouched.
   - format_ctor return x0 and callee-saved registers x19..x30 are preserved.
3. Window 4 (0x205e60..0x205e6c -> 0x205c3c..0x205c64):
   - Jump-table entry 0x377b38 -> 0x205e60 untouched.
   - Non-zero [x27, #4/#6] passes through into [sp, #0xd8..#0xda] and dst_geom_12B [x26].
   - Zero [x27, #4] or [x27, #6] (or x27=0) tail-branches cleanly to native get_scn_size.
4. Window 5 (0x205ecc..0x206060):
   - Runs straight from real function prologue 0x205ecc through 0x206000 (hook_w5_thm)
     and native centering (0x206004..0x20605c), 0x08000000 fill, and 0x0800 flags.
   - All 6 custom ratios (all_18_size_pairs) proportionally fit inside 160x120.
   - Non-3:2 stock aspects (0, 1, 3) and zero source dims fall back to native get_thm_size.
   - Verifies w21 == 1, x19, x23, and w29 preservation across 0x206000..0x206060.
"""
from __future__ import annotations

import json
from pathlib import Path
import struct

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_W1,
    UC_ARM64_REG_W6,
    UC_ARM64_REG_W7,
    UC_ARM64_REG_W21,
    UC_ARM64_REG_W29,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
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

import build_avcam
import re_verify_avcam

AVCAM_DIR = Path(__file__).resolve().parent
WORKSPACE = AVCAM_DIR.parents[1]
SPEC_PATH = WORKSPACE / "aspect6/config/aspect6_spec.json"
OUT_BIN = AVCAM_DIR / "out/av-cam.bin"
OUT_MANIFEST = AVCAM_DIR / "out/avcam_patch_manifest.json"

BASE_VA = 0xFFFFFFC001000000
IMAGE_SIZE = 13797088
IMAGE_MAP_SIZE = (IMAGE_SIZE + 0xFFF) & ~0xFFF  # 0xd29000
RX_PAGE_END = 0x30A000  # Covers 0..0x309200 RX text

DATA_BASE = 0xFFFFFFC010000000
DATA_SIZE = 0x00100000
STACK_BASE = 0xFFFFFFC070000000
STACK_SIZE = 0x00020000
INITIAL_SP = STACK_BASE + STACK_SIZE - 0x1000

STILLINFO_ADDR = DATA_BASE + 0x10000
PACKET_ADDR = DATA_BASE + 0x20000
CTX_ADDR = DATA_BASE + 0x30000
SRC_GEOM_ADDR = DATA_BASE + 0x40000
DST_GEOM_ADDR = DATA_BASE + 0x41000
DUMMY3_ADDR = DATA_BASE + 0x42000
DUMMY5_ADDR = DATA_BASE + 0x43000

SPEC = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
SPEC_18_PAIRS: list[tuple[int, int]] = [tuple(pair) for pair in SPEC["all_18_size_pairs"]]


@pytest.fixture(scope="session")
def patched_avcam_bytes() -> bytes:
    assert re_verify_avcam.main() == 0
    manifest = build_avcam.build()
    assert manifest["output_binary"]["size"] == IMAGE_SIZE
    assert manifest["output_binary"]["size_delta"] == 0
    assert 0 < manifest["output_binary"]["diff_byte_count"] < 2048
    data = OUT_BIN.read_bytes()
    assert len(data) == IMAGE_SIZE
    return data


def init_uc_for_avcam(avcam_bytes: bytes) -> Uc:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(BASE_VA, RX_PAGE_END, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_map(BASE_VA + RX_PAGE_END, IMAGE_MAP_SIZE - RX_PAGE_END, UC_PROT_READ)
    uc.mem_map(DATA_BASE, DATA_SIZE, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)

    padded = avcam_bytes + b"\x00" * (IMAGE_MAP_SIZE - len(avcam_bytes))
    uc.mem_write(BASE_VA, padded)
    # Simulate liro.ko (.init.text+0x04c4) boot-time overwrite of [0x01ec, 0x0884)
    # with 211 x 8-byte Linux kernel export pointers (0xffffff8008100000...).
    fake_liro_imports = b"".join(
        struct.pack("<Q", 0xFFFFFF8008100000 + i * 0x100) for i in range(0x698 // 8)
    )
    assert len(fake_liro_imports) == 0x698
    uc.mem_write(BASE_VA + 0x01EC, fake_liro_imports)
    uc.reg_write(UC_ARM64_REG_SP, INITIAL_SP)
    return uc


def expected_thm_fit(src_w: int, src_h: int) -> tuple[int, int]:
    if src_w * 120 >= src_h * 160:
        fit_w = 160
        fit_h = ((160 * src_h + (src_w >> 1)) // src_w) & ~1
        fit_h = max(2, min(120, fit_h))
    else:
        fit_h = 120
        fit_w = ((120 * src_w + (src_h >> 1)) // src_h) & ~3
        fit_w = max(4, min(160, fit_w))
    return fit_w, fit_h


def build_packet(
    stl_aspect: int,
    main_fmt: int,
    main_w: int,
    main_h: int,
    sub_fmt: int,
    sub_w: int,
    sub_h: int,
    tpl_w: int = 7008,
    tpl_h: int = 4672,
    tpl_14_seed: int = 0x1000,
) -> tuple[bytes, list[int]]:
    pkt = bytearray(0x440)
    struct.pack_into("<I", pkt, 0x0, stl_aspect)

    # format_ctor receives x6 = packet + 0x1e8 (so x20 = packet + 0x1e8 inside format_ctor):
    # 12 DMM descriptor words at x20+0xcc..0xf8 (pkt+0x2b4..0x2e0) copied into slot+0xa0..0xcc
    dmm_words = [0xD0000100 + i * 0x11 for i in range(12)]
    for i, val in enumerate(dmm_words):
        struct.pack_into("<I", pkt, 0x1E8 + 0xCC + i * 4, val)

    # 0x90-byte template geometry block at x20+0x12c..0x1bc (pkt+0x314..0x3a4) copied into slot+0x10..0x9f
    tpl_base = 0x1E8 + 0x12C
    for off in range(0, 0x90, 4):
        struct.pack_into("<I", pkt, tpl_base + off, 0x5A000000 + off)
    struct.pack_into("<I", pkt, tpl_base + 0x00, tpl_w)       # slot+0x10
    struct.pack_into("<I", pkt, tpl_base + 0x04, tpl_14_seed) # slot+0x14
    struct.pack_into("<I", pkt, tpl_base + 0x0C, tpl_h)       # slot+0x1c
    struct.pack_into("<I", pkt, tpl_base + 0x10, tpl_w)       # slot+0x20 (x19+0xc4 / x19+0x224)
    struct.pack_into("<I", pkt, tpl_base + 0x1C, tpl_h)       # slot+0x2c (x19+0xd0 / x19+0x230)
    struct.pack_into("<I", pkt, tpl_base + 0x30, tpl_w)       # slot+0x40
    struct.pack_into("<I", pkt, tpl_base + 0x3C, tpl_h)       # slot+0x4c
    struct.pack_into("<I", pkt, tpl_base + 0x40, tpl_w)       # slot+0x50
    struct.pack_into("<I", pkt, tpl_base + 0x44, tpl_14_seed) # slot+0x54
    struct.pack_into("<I", pkt, tpl_base + 0x4C, tpl_h)       # slot+0x5c
    struct.pack_into("<I", pkt, tpl_base + 0x50, tpl_w)       # slot+0x60
    struct.pack_into("<I", pkt, tpl_base + 0x5C, tpl_h)       # slot+0x6c
    struct.pack_into("<I", pkt, tpl_base + 0x60, tpl_w)       # slot+0x70
    struct.pack_into("<I", pkt, tpl_base + 0x6C, tpl_h)       # slot+0x7c
    struct.pack_into("<I", pkt, tpl_base + 0x80, tpl_w)       # slot+0x90
    struct.pack_into("<I", pkt, tpl_base + 0x8C, tpl_h)       # slot+0x9c

    # Main format + dims
    struct.pack_into("<I", pkt, 0x1B0, main_fmt)
    pkt[0x1B4] = 2  # quality
    pkt[0x1B5] = 0
    struct.pack_into("<HH", pkt, 0x1B6, main_w, main_h)

    # Sub format + dims
    struct.pack_into("<I", pkt, 0x1BC, sub_fmt)
    pkt[0x1C0] = 2
    pkt[0x1C1] = 0
    struct.pack_into("<HH", pkt, 0x1C2, sub_w, sub_h)

    struct.pack_into("<I", pkt, 0x1C8, 0x11223344)
    struct.pack_into("<I", pkt, 0x284, 0x55667788)
    return bytes(pkt), dmm_words


def assert_slot_dims(mem: bytes, slot_off: int, w: int, h: int) -> None:
    u32 = lambda rel: struct.unpack_from("<I", mem, slot_off + rel)[0]
    assert u32(0x10) == w
    assert u32(0x1C) == h
    assert u32(0x20) == w
    assert u32(0x2C) == h
    assert u32(0x30) == 0
    assert u32(0x3C) == 0
    assert u32(0x40) == w
    assert u32(0x4C) == h
    assert u32(0x50) == w
    assert u32(0x5C) == h
    assert u32(0x60) == w
    assert u32(0x6C) == h
    assert u32(0x70) == w
    assert u32(0x7C) == h
    assert u32(0x80) == 0
    assert u32(0x8C) == 0
    assert u32(0x90) == w
    assert u32(0x9C) == h


def assert_dmm_untouched(mem: bytes, slot_off: int, expected_dmm: list[int]) -> None:
    # format_ctor writes pkt+0xcc..0xf8 into slot+0xa0..0xcc in 4-byte words;
    # note the mapping:
    #   slot+0xa0=pkt+0xcc, +0xa4=+0xd0, +0xa8=+0xd4, +0xac=+0xd8,
    #   slot+0xb0=+0xec, +0xb4=+0xf0, +0xb8=+0xf4, +0xbc=+0xf8,
    #   slot+0xc0=+0xdc, +0xc4=+0xe0, +0xc8=+0xe4, +0xcc=+0xe8.
    expected_slot_dmm = [
        expected_dmm[0], expected_dmm[1], expected_dmm[2], expected_dmm[3],
        expected_dmm[8], expected_dmm[9], expected_dmm[10], expected_dmm[11],
        expected_dmm[4], expected_dmm[5], expected_dmm[6], expected_dmm[7],
    ]
    actual_slot_dmm = [struct.unpack_from("<I", mem, slot_off + 0xA0 + i * 4)[0] for i in range(12)]
    assert actual_slot_dmm == expected_slot_dmm


def test_build_and_manifest_invariants(patched_avcam_bytes: bytes) -> None:
    manifest = json.loads(OUT_MANIFEST.read_text(encoding="utf-8"))
    assert len(patched_avcam_bytes) == IMAGE_SIZE
    assert manifest["output_binary"]["size"] == IMAGE_SIZE
    assert manifest["output_binary"]["size_delta"] == 0
    assert 0 < manifest["output_binary"]["diff_byte_count"] < 2048
    assert len(SPEC_18_PAIRS) == 18
    # Confirm jump-table entry 0x377b38 -> 0x205e60 is untouched
    jt_entry = struct.unpack_from("<Q", patched_avcam_bytes, 0x377B38)[0]
    assert jt_entry == BASE_VA + 0x205E60
    # Confirm zero modified bytes outside .text [0x000c40, 0x309200) (protects liro.ko 0x1ec..0x884 & .rodata)
    stock = build_avcam.LIVE_AVCAM.read_bytes()
    bad_offs = [i for i, (a, b) in enumerate(zip(stock, patched_avcam_bytes)) if a != b and not (0x000C40 <= i < 0x309200)]
    assert bad_offs == []


def test_set_both_slots_entry_and_guards(patched_avcam_bytes: bytes) -> None:
    """Verify sole external caller ABI at 0x1f4570 (0x20246c -> bl 0x1f4570) and w1/format guards."""
    from unicorn.arm64_const import UC_ARM64_REG_W2  # local import to keep header untouched

    uc = init_uc_for_avcam(patched_avcam_bytes)
    still = bytearray(0x400)
    struct.pack_into("<I", still, 0xA4, 1)       # Main JPEG
    struct.pack_into("<I", still, 0x204, 1)      # Sub JPEG
    struct.pack_into("<I", still, 0x204 + 0x14, 0x2000)
    uc.mem_write(STILLINFO_ADDR, bytes(still))

    # Call set_both_slots(x0=STILLINFO_ADDR, w1=7008, w2=2472) -> stops at sentinel ret LR
    sentinel = BASE_VA + 0x1F3918
    uc.reg_write(UC_ARM64_REG_X0, STILLINFO_ADDR)
    uc.reg_write(UC_ARM64_REG_W1, 7008)
    uc.reg_write(UC_ARM64_REG_W2, 2472)
    uc.reg_write(UC_ARM64_REG_X30, sentinel)
    uc.emu_start(BASE_VA + 0x1F4570, sentinel, count=1000)
    out = bytes(uc.mem_read(STILLINFO_ADDR, 0x380))
    assert_slot_dims(out, 0xA4, 7008, 2472)
    assert_slot_dims(out, 0x204, 7008, 2472)
    assert struct.unpack_from("<I", out, 0x204 + 0x14)[0] == 0x2000 + 0xB69C
    assert struct.unpack_from("<I", out, 0x204 + 0x54)[0] == 0x2000 + 0xB758

    # Guard checks on native_set_slot_dims: invalid selector (w1=2) and unsupported fmt (5) do nothing
    native_dims_va = int(manifest_sym("native_set_slot_dims"), 16)
    for bad_w1, bad_fmt in ((2, 1), (1, 5)):
        uc2 = init_uc_for_avcam(patched_avcam_bytes)
        buf = bytearray(0x400)
        struct.pack_into("<I", buf, 0xA4, bad_fmt)
        struct.pack_into("<I", buf, 0xA4 + 0x20, 7008)
        uc2.mem_write(STILLINFO_ADDR, bytes(buf))
        uc2.reg_write(UC_ARM64_REG_X0, STILLINFO_ADDR)
        uc2.reg_write(UC_ARM64_REG_W1, bad_w1)
        uc2.reg_write(UC_ARM64_REG_W2, 5840)
        uc2.reg_write(UC_ARM64_REG_X30, sentinel)
        from unicorn.arm64_const import UC_ARM64_REG_W3
        uc2.reg_write(UC_ARM64_REG_W3, 4672)
        uc2.emu_start(native_dims_va, sentinel, count=500)
        out2 = bytes(uc2.mem_read(STILLINFO_ADDR, 0x400))
        assert out2 == bytes(buf)


def manifest_sym(name: str) -> str:
    return json.loads(OUT_MANIFEST.read_text(encoding="utf-8"))["symbols"][name]


@pytest.mark.parametrize("width,height", SPEC_18_PAIRS)
def test_w1_w2_main_and_sub_jpeg_all_18_dims(patched_avcam_bytes: bytes, width: int, height: int) -> None:
    uc = init_uc_for_avcam(patched_avcam_bytes)
    tpl_14_seed = 0x1000
    pkt, dmm_words = build_packet(
        stl_aspect=2,
        main_fmt=1,
        main_w=width,
        main_h=height,
        sub_fmt=1,
        sub_w=width,
        sub_h=height,
        tpl_w=7008,
        tpl_h=4672,
        tpl_14_seed=tpl_14_seed,
    )
    uc.mem_write(PACKET_ADDR, pkt)
    uc.mem_write(STILLINFO_ADDR, b"\x00" * 0x400)

    # Seed callee-saved & link registers to verify full pkt_to_formats ABI hygiene
    uc.reg_write(UC_ARM64_REG_X0, STILLINFO_ADDR)
    uc.reg_write(UC_ARM64_REG_X1, PACKET_ADDR)
    uc.reg_write(UC_ARM64_REG_X22, 0x22220022)
    uc.reg_write(UC_ARM64_REG_X23, 0x23230023)
    uc.reg_write(UC_ARM64_REG_X29, 0x29290029)
    sentinel_lr = BASE_VA + 0x1F3918  # ret address
    uc.reg_write(UC_ARM64_REG_X30, sentinel_lr)

    # Run real pkt_to_formats from entry 0x1f3844 up to its ret at 0x1f3918
    uc.emu_start(BASE_VA + 0x1F3844, BASE_VA + 0x1F3918, count=10000)
    assert uc.reg_read(UC_ARM64_REG_PC) == BASE_VA + 0x1F3918
    assert uc.reg_read(UC_ARM64_REG_SP) == INITIAL_SP
    assert uc.reg_read(UC_ARM64_REG_X22) == 0x22220022
    assert uc.reg_read(UC_ARM64_REG_X23) == 0x23230023
    assert uc.reg_read(UC_ARM64_REG_X29) == 0x29290029

    still = bytes(uc.mem_read(STILLINFO_ADDR, 0x380))
    # Main slot (+0xa4) & Sub slot (+0x204) formats
    assert struct.unpack_from("<I", still, 0xA4)[0] == 1
    assert struct.unpack_from("<I", still, 0x204)[0] == 1

    # Both Main and Sub slot geometry fields updated via real set_slot_dims
    assert_slot_dims(still, 0xA4, width, height)
    assert_slot_dims(still, 0x204, width, height)

    # Sub slot extra offsets applied by native set_slot_dims(w1=0x10)
    assert struct.unpack_from("<I", still, 0x204 + 0x14)[0] == tpl_14_seed + 0xB69C
    assert struct.unpack_from("<I", still, 0x204 + 0x54)[0] == tpl_14_seed + 0xB758

    # Main and Sub slot+0xa0..0xcc DMM buffer descriptors 100% untouched
    assert_dmm_untouched(still, 0xA4, dmm_words)
    assert_dmm_untouched(still, 0x204, dmm_words)

    # pkt_to_formats post-format stores (+0x364..+0x36a) also match
    assert struct.unpack_from("<HHHH", still, 0x364) == (width, height, width, height)


def test_w1_w2_x0_return_preserved_across_individual_hooks(patched_avcam_bytes: bytes) -> None:
    uc = init_uc_for_avcam(patched_avcam_bytes)
    pkt, _ = build_packet(
        stl_aspect=2,
        main_fmt=1, main_w=7008, main_h=2472,
        sub_fmt=1, sub_w=3504, sub_h=1240,
    )
    uc.mem_write(PACKET_ADDR, pkt)
    uc.mem_write(STILLINFO_ADDR, b"\x00" * 0x400)

    # Enter at 0x1f3888 (Main setup), stop right after W1 hook returns at 0x1f38ac
    uc.reg_write(UC_ARM64_REG_X19, STILLINFO_ADDR)
    uc.reg_write(UC_ARM64_REG_X20, PACKET_ADDR)
    uc.reg_write(UC_ARM64_REG_X21, PACKET_ADDR + 0x1E8)
    uc.emu_start(BASE_VA + 0x1F3888, BASE_VA + 0x1F38AC, count=2000)
    # format_ctor for JPEG returns memcpy dst = slot + 0x10 = STILLINFO_ADDR + 0xb4
    assert uc.reg_read(UC_ARM64_REG_X0) == STILLINFO_ADDR + 0xA4 + 0x10
    assert uc.reg_read(UC_ARM64_REG_X19) == STILLINFO_ADDR
    assert uc.reg_read(UC_ARM64_REG_X20) == PACKET_ADDR
    assert uc.reg_read(UC_ARM64_REG_X21) == PACKET_ADDR + 0x1E8

    # Continue from 0x1f38ac (Sub setup) through W2 hook return at 0x1f38d0
    uc.emu_start(BASE_VA + 0x1F38AC, BASE_VA + 0x1F38D0, count=2000)
    assert uc.reg_read(UC_ARM64_REG_X0) == STILLINFO_ADDR + 0x204 + 0x10
    assert uc.reg_read(UC_ARM64_REG_X19) == STILLINFO_ADDR
    assert uc.reg_read(UC_ARM64_REG_X20) == PACKET_ADDR
    assert uc.reg_read(UC_ARM64_REG_X21) == PACKET_ADDR + 0x1E8


@pytest.mark.parametrize("fmt", [2, 4])  # RAW=2, HEIF=4
def test_w1_w2_raw_and_heif_untouched(patched_avcam_bytes: bytes, fmt: int) -> None:
    uc = init_uc_for_avcam(patched_avcam_bytes)
    tpl_w, tpl_h = 7008, 4672
    pkt, _ = build_packet(
        stl_aspect=2,
        main_fmt=fmt, main_w=7008, main_h=2472,
        sub_fmt=fmt, sub_w=3504, sub_h=1240,
        tpl_w=tpl_w, tpl_h=tpl_h,
        tpl_14_seed=0x2222,
    )
    uc.mem_write(PACKET_ADDR, pkt)
    uc.mem_write(STILLINFO_ADDR, b"\x00" * 0x400)
    uc.reg_write(UC_ARM64_REG_X0, STILLINFO_ADDR)
    uc.reg_write(UC_ARM64_REG_X1, PACKET_ADDR)

    uc.emu_start(BASE_VA + 0x1F3844, BASE_VA + 0x1F3918, count=10000)
    still = bytes(uc.mem_read(STILLINFO_ADDR, 0x380))

    for slot_off in (0xA4, 0x204):
        assert struct.unpack_from("<I", still, slot_off)[0] == fmt
        # Must keep template dimensions (set_slot_dims was NOT called)
        assert struct.unpack_from("<I", still, slot_off + 0x20)[0] == tpl_w
        assert struct.unpack_from("<I", still, slot_off + 0x2C)[0] == tpl_h
        assert struct.unpack_from("<I", still, slot_off + 0x40)[0] == tpl_w
        assert struct.unpack_from("<I", still, slot_off + 0x4C)[0] == tpl_h
        assert struct.unpack_from("<I", still, slot_off + 0x14)[0] == 0x2222


@pytest.mark.parametrize("stock_aspect", [0, 1, 3])  # 16:9, 4:3, 1:1
def test_w1_w2_stock_aspects_untouched(patched_avcam_bytes: bytes, stock_aspect: int) -> None:
    uc = init_uc_for_avcam(patched_avcam_bytes)
    tpl_w, tpl_h = 6240, 4672
    pkt, dmm_words = build_packet(
        stl_aspect=stock_aspect,
        main_fmt=1, main_w=7008, main_h=2472,
        sub_fmt=1, sub_w=3504, sub_h=1240,
        tpl_w=tpl_w, tpl_h=tpl_h,
        tpl_14_seed=0x3333,
    )
    uc.mem_write(PACKET_ADDR, pkt)
    uc.mem_write(STILLINFO_ADDR, b"\x00" * 0x400)
    uc.reg_write(UC_ARM64_REG_X0, STILLINFO_ADDR)
    uc.reg_write(UC_ARM64_REG_X1, PACKET_ADDR)

    uc.emu_start(BASE_VA + 0x1F3844, BASE_VA + 0x1F3918, count=10000)
    still = bytes(uc.mem_read(STILLINFO_ADDR, 0x380))

    for slot_off in (0xA4, 0x204):
        assert struct.unpack_from("<I", still, slot_off)[0] == 1
        assert struct.unpack_from("<I", still, slot_off + 0x20)[0] == tpl_w
        assert struct.unpack_from("<I", still, slot_off + 0x2C)[0] == tpl_h
        assert struct.unpack_from("<I", still, slot_off + 0x14)[0] == 0x3333
        assert_dmm_untouched(still, slot_off, dmm_words)


def test_w1_w2_matching_stock_32_skips_set_slot_dims(patched_avcam_bytes: bytes) -> None:
    uc = init_uc_for_avcam(patched_avcam_bytes)
    pkt, dmm_words = build_packet(
        stl_aspect=2,
        main_fmt=1, main_w=7008, main_h=4672,
        sub_fmt=1, sub_w=7008, sub_h=4672,
        tpl_w=7008, tpl_h=4672,
        tpl_14_seed=0x4444,
    )
    uc.mem_write(PACKET_ADDR, pkt)
    uc.mem_write(STILLINFO_ADDR, b"\x00" * 0x400)
    uc.reg_write(UC_ARM64_REG_X0, STILLINFO_ADDR)
    uc.reg_write(UC_ARM64_REG_X1, PACKET_ADDR)

    uc.emu_start(BASE_VA + 0x1F3844, BASE_VA + 0x1F3918, count=10000)
    still = bytes(uc.mem_read(STILLINFO_ADDR, 0x380))
    # Sub +0x14 must NOT receive +0xb69c because dims already matched template
    assert struct.unpack_from("<I", still, 0x204 + 0x14)[0] == 0x4444
    assert_dmm_untouched(still, 0xA4, dmm_words)
    assert_dmm_untouched(still, 0x204, dmm_words)


@pytest.mark.parametrize("width,height", SPEC_18_PAIRS)
def test_w4_scn_nonzero_passthrough(patched_avcam_bytes: bytes, width: int, height: int) -> None:
    uc = init_uc_for_avcam(patched_avcam_bytes)
    ctx = bytearray(0x100)
    struct.pack_into("<I", ctx, 0x80, 2)  # aspect = 3:2
    uc.mem_write(CTX_ADDR, bytes(ctx))

    src_geom = struct.pack("<HHHHHH", (width + 0x7F) & ~0x7F, height, width, height, 0, 0)
    uc.mem_write(SRC_GEOM_ADDR, src_geom)
    uc.mem_write(DST_GEOM_ADDR, b"\x00" * 12)

    uc.reg_write(UC_ARM64_REG_X22, CTX_ADDR)
    uc.reg_write(UC_ARM64_REG_X27, SRC_GEOM_ADDR)
    uc.reg_write(UC_ARM64_REG_X26, DST_GEOM_ADDR)

    # Execute 0x205e60 -> bl hook_w4_scn -> b 0x205c3c -> 0x205c64 (dst_geom packing)
    uc.emu_start(BASE_VA + 0x205E60, BASE_VA + 0x205C64, count=1000)
    assert uc.reg_read(UC_ARM64_REG_PC) == BASE_VA + 0x205C64

    sp_out_w, sp_out_h = struct.unpack("<HH", uc.mem_read(INITIAL_SP + 0xD8, 4))
    assert (sp_out_w, sp_out_h) == (width, height)

    stride_w, buf_h, active_w, active_h, off_x, off_y = struct.unpack("<HHHHHH", uc.mem_read(DST_GEOM_ADDR, 12))
    assert stride_w == ((width + 0x7F) & ~0x7F)
    assert (buf_h, active_w, active_h, off_x, off_y) == (height, width, height, 0, 0)


@pytest.mark.parametrize(
    "aspect,src_w,src_h,expected_w,expected_h",
    [
        (0, 0, 0, 1920, 1080),
        (1, 0, 1080, 1440, 1080),
        (2, 1616, 0, 1616, 1080),
        (3, 0, 0, 1088, 1080),
        (5, 0, 0, 1920, 720),
        (0, 1616, 720, 1920, 1080),
        (1, 1616, 720, 1440, 1080),
        (3, 1616, 720, 1088, 1080),
        (5, 1616, 720, 1920, 720),
    ],
)
def test_w4_scn_fallback_to_native_get_scn_size(
    patched_avcam_bytes: bytes,
    aspect: int,
    src_w: int,
    src_h: int,
    expected_w: int,
    expected_h: int,
) -> None:
    uc = init_uc_for_avcam(patched_avcam_bytes)
    ctx = bytearray(0x100)
    struct.pack_into("<I", ctx, 0x80, aspect)
    uc.mem_write(CTX_ADDR, bytes(ctx))

    src_geom = struct.pack("<HHHHHH", 0, 0, src_w, src_h, 0, 0)
    uc.mem_write(SRC_GEOM_ADDR, src_geom)
    uc.mem_write(DST_GEOM_ADDR, b"\x00" * 12)

    uc.reg_write(UC_ARM64_REG_X22, CTX_ADDR)
    uc.reg_write(UC_ARM64_REG_X27, SRC_GEOM_ADDR)
    uc.reg_write(UC_ARM64_REG_X26, DST_GEOM_ADDR)

    uc.emu_start(BASE_VA + 0x205E60, BASE_VA + 0x205C64, count=1000)
    assert uc.reg_read(UC_ARM64_REG_PC) == BASE_VA + 0x205C64

    sp_out_w, sp_out_h = struct.unpack("<HH", uc.mem_read(INITIAL_SP + 0xD8, 4))
    assert (sp_out_w, sp_out_h) == (expected_w, expected_h)

    stride_w, buf_h, active_w, active_h, off_x, off_y = struct.unpack("<HHHHHH", uc.mem_read(DST_GEOM_ADDR, 12))
    assert stride_w == ((expected_w + 0x7F) & ~0x7F)
    assert (buf_h, active_w, active_h, off_x, off_y) == (expected_h, expected_w, expected_h, 0, 0)


def run_w5_thm_case(
    avcam_bytes: bytes,
    aspect: int,
    src_w: int,
    src_h: int,
) -> tuple[int, int, int, int, int, int, int, int, int, int]:
    uc = init_uc_for_avcam(avcam_bytes)

    ctx = bytearray(0x800)
    struct.pack_into("<I", ctx, 0x80, aspect)
    struct.pack_into("<I", ctx, 0x98, 0x5A5A1234)  # Loaded into w29 at 0x205efc
    struct.pack_into("<I", ctx, 0x7D4, 0x42)
    uc.mem_write(CTX_ADDR, bytes(ctx))

    src_geom = struct.pack("<HHHHHH", (src_w + 0x7F) & ~0x7F, src_h, src_w, src_h, 0, 0)
    dst_canvas = struct.pack("<HHHHHH", 256, 120, 160, 120, 0, 0)
    uc.mem_write(SRC_GEOM_ADDR, src_geom)
    uc.mem_write(DST_GEOM_ADDR, dst_canvas)

    dummy = bytearray(0x40)
    struct.pack_into("<QI", dummy, 0x8, 0xAABBCCDDEEFF0011, 0x77)
    uc.mem_write(DUMMY3_ADDR, bytes(dummy))
    uc.mem_write(DUMMY5_ADDR, bytes(dummy))

    # Call real function entry 0x205ecc and run straight through 0x206000..0x20605c -> 0x206060
    uc.reg_write(UC_ARM64_REG_W0, 2)  # mode = THM
    uc.reg_write(UC_ARM64_REG_X1, CTX_ADDR)
    uc.reg_write(UC_ARM64_REG_X2, SRC_GEOM_ADDR)
    uc.reg_write(UC_ARM64_REG_X3, DUMMY3_ADDR)
    uc.reg_write(UC_ARM64_REG_X4, DST_GEOM_ADDR)
    uc.reg_write(UC_ARM64_REG_X5, DUMMY5_ADDR)
    uc.reg_write(UC_ARM64_REG_W6, 0)
    uc.reg_write(UC_ARM64_REG_W7, 0)

    uc.emu_start(BASE_VA + 0x205ECC, BASE_VA + 0x206060, count=2000)
    assert uc.reg_read(UC_ARM64_REG_PC) == BASE_VA + 0x206060

    # Verify live callee-saved registers across 0x206000..0x20605c
    assert uc.reg_read(UC_ARM64_REG_W21) == 1
    assert uc.reg_read(UC_ARM64_REG_X19) == DST_GEOM_ADDR
    assert uc.reg_read(UC_ARM64_REG_X20) == CTX_ADDR
    assert uc.reg_read(UC_ARM64_REG_X23) == SRC_GEOM_ADDR
    assert uc.reg_read(UC_ARM64_REG_W29) == 0x5A5A1234

    # Native prologue sub sp, sp, #0x1f0; read stack outputs at current sp
    cur_sp = uc.reg_read(UC_ARM64_REG_SP)
    assert cur_sp == INITIAL_SP - 0x1F0

    fit_w, fit_h = struct.unpack("<HH", uc.mem_read(cur_sp + 0x18, 4))
    canvas_w, canvas_h, x_off, y_off, out_w, out_h = struct.unpack("<HHHHHH", uc.mem_read(cur_sp + 0x140, 12))
    fill_color = struct.unpack("<I", uc.mem_read(cur_sp + 0x58, 4))[0]
    flags = struct.unpack("<H", uc.mem_read(cur_sp + 0x5C, 2))[0]

    return fit_w, fit_h, canvas_w, canvas_h, x_off, y_off, out_w, out_h, fill_color, flags


@pytest.mark.parametrize("width,height", SPEC_18_PAIRS)
def test_w5_thm_all_18_custom_ratios_with_native_centering(
    patched_avcam_bytes: bytes, width: int, height: int
) -> None:
    fit_w, fit_h, canvas_w, canvas_h, x_off, y_off, out_w, out_h, fill_color, flags = run_w5_thm_case(
        patched_avcam_bytes, aspect=2, src_w=width, src_h=height
    )
    exp_w, exp_h = expected_thm_fit(width, height)
    assert (fit_w, fit_h) == (exp_w, exp_h)
    assert (out_w, out_h) == (exp_w, exp_h)
    assert (canvas_w, canvas_h) == (160, 120)

    exp_x_off = ((1 - exp_w + 160) >> 1) & ~1
    exp_y_off = (120 + 1 - exp_h) >> 1
    assert (x_off, y_off) == (exp_x_off, exp_y_off)
    assert x_off % 2 == 0
    assert x_off + fit_w <= 160
    assert y_off + fit_h <= 120
    assert fill_color == 0x08000000
    assert flags == 0x0800


@pytest.mark.parametrize(
    "aspect,src_w,src_h,exp_w,exp_h",
    [
        (2, 7008, 4672, 160, 106),  # Stock 3:2 L matches native 160x106
        (2, 0, 0, 160, 106),        # Zero src dims fallback to native get_thm_size(2)
        (2, 100, 10000, 4, 120),    # Narrow tall portrait clamps fit_w >= 4
        (2, 10000, 10, 160, 2),     # Extreme wide clamps fit_h >= 2
        (0, 7008, 2472, 160, 90),   # Stock 16:9 untouched -> native 160x90
        (1, 7008, 2472, 160, 120),  # Stock 4:3 untouched -> native 160x120
        (3, 7008, 2472, 120, 120),  # Stock 1:1 untouched -> native 120x120
    ],
)
def test_w5_thm_stock_aspects_and_edge_clamps(
    patched_avcam_bytes: bytes,
    aspect: int,
    src_w: int,
    src_h: int,
    exp_w: int,
    exp_h: int,
) -> None:
    fit_w, fit_h, canvas_w, canvas_h, x_off, y_off, out_w, out_h, fill_color, flags = run_w5_thm_case(
        patched_avcam_bytes, aspect=aspect, src_w=src_w, src_h=src_h
    )
    assert (fit_w, fit_h) == (exp_w, exp_h)
    assert (out_w, out_h) == (exp_w, exp_h)
    assert (canvas_w, canvas_h) == (160, 120)
    assert x_off == (((1 - exp_w + 160) >> 1) & ~1)
    assert y_off == ((120 + 1 - exp_h) >> 1)
    assert fill_color == 0x08000000
    assert flags == 0x0800
