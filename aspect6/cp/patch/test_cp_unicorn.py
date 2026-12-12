#!/usr/bin/env python3
"""Unicorn ARM/Thumb-2 emulation verification for Sony A7C II 2.01 patched cpapp-b.bin.

Exercises the real patched aspect6/cp/out/cpapp-b.bin (14 BL hooks, BOOT mappings
patches, Thumb->ARM veneers calling real native ARM memcpy/heif_memcpy/bzero,
all 6 custom aspect ratios across all 18 (w,h) pairs, RAW immunity, HEIF 0x23c
tri-crop, thumbnail 160x120 letterboxing, prereview 1005/1012, and pool lifecycle).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct

import pytest
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

CP_DIR = Path(__file__).resolve().parents[1]
WORKSPACE = CP_DIR.parents[1]
SPEC_PATH = WORKSPACE / "aspect6/config/aspect6_spec.json"
LIVE_CP = WORKSPACE / "backups/gate1_live_20261123_full_primary/original/cpapp-b.bin"
PATCHED_CP = CP_DIR / "out/cpapp-b.bin"
MANIFEST_PATH = CP_DIR / "out/cp_patch_manifest.json"
RE_MAP_PATH = CP_DIR / "re/cp_a7c2_201_map.json"

BASE_VA = 0x00108000
BIN_MAP_SIZE = 0x01200000  # covers 0x00108000 .. 0x01308000

GFW_CONFIG = 0x0165A720
GFW_ASPECT_OFF = 0xE0
GFW_MANAGER_REQ = 0x0171F4D8
GFW_SNAPSHOT = 0x0171F500
GFW_COPY_LEN = 0xD64

POOL_ADDR = 0x0110EC44
POOL_COUNT_ADDR = 0x0110EC48
POOL_BASE_ADDR = 0x0110EC54
POOL_STRIDE = 0x67B8
TASK_POOL_BASE = 0x02000000
TASK_POOL_COUNT = 8

SCRATCH_BASE = 0x02400000
STACK_BASE = 0x03000000
STACK_SIZE = 0x00020000
STACK_TOP = STACK_BASE + STACK_SIZE - 0x200
STOP_ADDR = 0x03100000

NATIVE_CAPTURE_COPY_THM = 0x004714AC
NATIVE_NOTIFY_DIM_THM = 0x004A82F4
NATIVE_POOL_RELEASE_THM = 0x004796A8
NATIVE_PREREVIEW_FMT_THM = 0x004B0A78

TASK_ASPECT_OFF = 0x24
TASK_FLAGS_OFF = 0x3C
TASK_MAIN_FMT = 0x5A88
TASK_SUB_FMT = 0x5A90
TASK_REQ_ID = 0x5C04
TASK_HEIF_UNION = 0x5C58
TASK_JPEG_MAIN = 0x6088
TASK_JPEG_SCN = 0x60EC

SIZE_SPECS = [
    (0, "L_33M", (7008, 4672)),
    (1, "M_14M", (4608, 3072)),
    (2, "S_8M", (3504, 2336)),
]

SPEC = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
MANIFEST = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
RE_MAP = json.loads(RE_MAP_PATH.read_text(encoding="utf-8"))
PATCHED_BYTES = PATCHED_CP.read_bytes()
HOOKS = {h["id"]: int(h["va"], 16) for h in MANIFEST["hooks"]}


def _write_u32(mu: Uc, addr: int, val: int) -> None:
    mu.mem_write(addr, struct.pack("<I", val & 0xFFFFFFFF))


def _read_u32(mu: Uc, addr: int) -> int:
    return struct.unpack("<I", mu.mem_read(addr, 4))[0]


def _write_geo(mu: Uc, addr: int, cw: int, ch: int, w: int, h: int, x: int = 0, y: int = 0) -> None:
    mu.mem_write(addr, struct.pack("<6H", cw, ch, w, h, x, y))


def _read_geo(mu: Uc, addr: int) -> tuple[int, int, int, int, int, int]:
    return struct.unpack("<6H", mu.mem_read(addr, 12))


class CPHarness:
    """Unicorn ARM/Thumb-2 harness loading real patched cpapp-b.bin with real ARM memops."""

    def __init__(self) -> None:
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.mu.mem_map(BASE_VA, BIN_MAP_SIZE, UC_PROT_ALL)
        self.mu.mem_write(BASE_VA, PATCHED_BYTES)
        # Zero BSS cave cleanly
        self.mu.mem_write(0x0011D000, b"\x00" * 0x400)

        # GFW RAM region covering 0x0165a720 and 0x0171f4d8..0x01720264
        self.mu.mem_map(0x01650000, 0x00100000, UC_PROT_ALL)
        # Task pool RAM (8 slots * 0x67b8)
        self.mu.mem_map(TASK_POOL_BASE, 0x00100000, UC_PROT_ALL)
        # Scratch RAM for destinations / notify buffers / thumbnails
        self.mu.mem_map(SCRATCH_BASE, 0x00100000, UC_PROT_ALL)
        # Stack + sentinel stop page
        self.mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        self.mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)

        _write_u32(self.mu, POOL_COUNT_ADDR, TASK_POOL_COUNT)
        _write_u32(self.mu, POOL_BASE_ADDR, TASK_POOL_BASE)

        self.stub_calls: list[dict] = []
        self.notify_dim_result: tuple[int, int] = (7008, 4672)
        self.pool_release_ret: int = 1
        self.prereview_captured: dict | None = None
        self._install_stubs()

    def task_addr(self, slot: int) -> int:
        return TASK_POOL_BASE + slot * POOL_STRIDE

    def _install_stubs(self) -> None:
        # Place Thumb `bx lr` (0x4770) at the 4 mocked native Thumb function entries so
        # Unicorn itself executes the Thumb interworking return (`bx lr` -> LR bit 0 -> CPSR.T).
        for addr in (
            NATIVE_CAPTURE_COPY_THM,
            NATIVE_NOTIFY_DIM_THM,
            NATIVE_POOL_RELEASE_THM,
            NATIVE_PREREVIEW_FMT_THM,
        ):
            self.mu.mem_write(addr, b"\x70\x47")

        def hook_code(uc: Uc, address: int, size: int, user_data: object) -> None:
            if address == NATIVE_CAPTURE_COPY_THM:
                dst = uc.reg_read(UC_ARM_REG_R0)
                src = uc.reg_read(UC_ARM_REG_R1)
                aspect = _read_u32(uc, src + GFW_ASPECT_OFF)
                _write_u32(uc, dst + 4, aspect)
                self.stub_calls.append({"fn": "capture_copy", "dst": dst, "src": src, "aspect": aspect})
            elif address == NATIVE_NOTIFY_DIM_THM:
                r0 = uc.reg_read(UC_ARM_REG_R0)
                r1 = uc.reg_read(UC_ARM_REG_R1)
                r2 = uc.reg_read(UC_ARM_REG_R2)
                r3 = uc.reg_read(UC_ARM_REG_R3)
                sp = uc.reg_read(UC_ARM_REG_SP)
                arg5 = _read_u32(uc, sp)
                w, h = self.notify_dim_result
                uc.mem_write(r0, struct.pack("<2H", w, h))
                self.stub_calls.append({"fn": "notify_dim", "r0": r0, "r1": r1, "r2": r2, "r3": r3, "arg5": arg5})
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif address == NATIVE_POOL_RELEASE_THM:
                pool = uc.reg_read(UC_ARM_REG_R0)
                task = uc.reg_read(UC_ARM_REG_R1)
                self.stub_calls.append({"fn": "pool_release", "pool": pool, "task": task})
                uc.reg_write(UC_ARM_REG_R0, self.pool_release_ret)
            elif address == NATIVE_PREREVIEW_FMT_THM:
                sp = uc.reg_read(UC_ARM_REG_SP)
                stack_args = list(struct.unpack("<10I", uc.mem_read(sp, 40)))
                self.prereview_captured = {
                    "r0": uc.reg_read(UC_ARM_REG_R0),
                    "r1": uc.reg_read(UC_ARM_REG_R1),
                    "r2": uc.reg_read(UC_ARM_REG_R2),
                    "r3": uc.reg_read(UC_ARM_REG_R3),
                    "r12": uc.reg_read(UC_ARM_REG_R12),
                    "lr": uc.reg_read(UC_ARM_REG_LR),
                    "args": stack_args,
                }
                self.stub_calls.append({"fn": "prereview_fmt"})

        for addr in (
            NATIVE_CAPTURE_COPY_THM,
            NATIVE_NOTIFY_DIM_THM,
            NATIVE_POOL_RELEASE_THM,
            NATIVE_PREREVIEW_FMT_THM,
        ):
            self.mu.hook_add(UC_HOOK_CODE, hook_code, begin=addr, end=addr)

    def run_hook(
        self,
        hook_id: str,
        *,
        regs: dict[int, int] | None = None,
        sp: int = STACK_TOP,
        cpsr_flags: int | None = None,
    ) -> dict[int, int]:
        va = HOOKS[hook_id]
        defaults = {
            UC_ARM_REG_R0: 0,
            UC_ARM_REG_R1: 0,
            UC_ARM_REG_R2: 0,
            UC_ARM_REG_R3: 0,
            UC_ARM_REG_R4: 0,
            UC_ARM_REG_R5: 0,
            UC_ARM_REG_R9: 0,
            UC_ARM_REG_R10: 0,
            UC_ARM_REG_R12: 0,
            UC_ARM_REG_SP: sp,
            UC_ARM_REG_LR: STOP_ADDR | 1,
        }
        if regs:
            defaults.update(regs)
        for reg, val in defaults.items():
            self.mu.reg_write(reg, val & 0xFFFFFFFF)
        cpsr = (1 << 5) | 0x13
        if cpsr_flags is not None:
            cpsr = (cpsr & 0x0FFFFFFF) | (cpsr_flags & 0xF0000000)
        self.mu.reg_write(UC_ARM_REG_CPSR, cpsr)

        self.mu.emu_start(va | 1, va + 4, timeout=2_000_000, count=200_000)
        assert self.mu.reg_read(UC_ARM_REG_PC) == va + 4, (
            f"{hook_id}: stopped at 0x{self.mu.reg_read(UC_ARM_REG_PC):08x}, expected 0x{va + 4:08x}"
        )
        return {
            r: self.mu.reg_read(r)
            for r in (
                UC_ARM_REG_R0,
                UC_ARM_REG_R1,
                UC_ARM_REG_R2,
                UC_ARM_REG_R3,
                UC_ARM_REG_R4,
                UC_ARM_REG_R5,
                UC_ARM_REG_R9,
                UC_ARM_REG_R10,
                UC_ARM_REG_R12,
                UC_ARM_REG_SP,
                UC_ARM_REG_LR,
                UC_ARM_REG_CPSR,
            )
        }

    def latch_slot(self, slot: int, wire: int, req_id: int = 0x1234) -> int:
        # Execute CP's 0x402d receiver through its real packet load and config stores.
        packet = SCRATCH_BASE + 0x100
        self.mu.mem_write(packet, struct.pack("<BxHIB15x", 5, 0x402D, 0, wire))
        self.mu.reg_write(UC_ARM_REG_R0, packet)
        self.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
        self.mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        self.mu.emu_start(0x003561CD, 0x0035623C, timeout=2_000_000, count=200_000)
        assert self.mu.reg_read(UC_ARM_REG_PC) == 0x0035623C
        _write_u32(self.mu, GFW_MANAGER_REQ, req_id)
        self.run_hook(
            "02_freeze_copy",
            regs={
                UC_ARM_REG_R0: GFW_SNAPSHOT,
                UC_ARM_REG_R1: GFW_CONFIG,
                UC_ARM_REG_R2: GFW_COPY_LEN,
            },
        )
        task = self.task_addr(slot)
        _write_u32(self.mu, task + TASK_REQ_ID, req_id)
        self.run_hook(
            "03_capture_copy",
            regs={
                UC_ARM_REG_R0: task + 0x20,
                UC_ARM_REG_R1: GFW_SNAPSHOT,
            },
        )
        return task


def test_cp_binary_invariants_and_custom_look_preservation() -> None:
    live = LIVE_CP.read_bytes()
    expected_cp = SPEC["live_baseline_hashes"]["/cp/cpapp-b.bin"]
    assert len(PATCHED_BYTES) == len(live) == expected_cp["size"]
    assert hashlib.sha256(live).hexdigest() == expected_cp["sha256"]
    assert hashlib.sha256(PATCHED_BYTES).hexdigest() == MANIFEST["output_binary"]["sha256"]
    assert MANIFEST["output_binary"]["size_delta"] == 0
    assert 0 < MANIFEST["output_binary"]["diff_byte_count"] < 8192
    assert len(MANIFEST["hooks"]) == 14
    release_offset = 0x00B0F8AA - BASE_VA
    assert PATCHED_BYTES[release_offset:release_offset + 4] == live[release_offset:release_offset + 4]

    assert PATCHED_BYTES[0x508B2C:0x508B30].hex() == "0c50a0e3"
    assert PATCHED_BYTES[0x50AE50:0x50AE54].hex() == "0c30a0e3"
    assert PATCHED_BYTES[0x508B44:0x508B48].hex() == MANIFEST["mmu_patches"][0]["after_hex"]

    spans = RE_MAP["custom_look_preservation"]["spans"]
    assert len(spans) == 37
    for sp in spans:
        s = int(sp["off_start"], 16)
        e = int(sp["off_end"], 16)
        assert PATCHED_BYTES[s:e] == live[s:e]


def test_hook01_cp_select_all_wires_and_register_preservation() -> None:
    h = CPHarness()
    for ratio in SPEC["aspect_ratios"]:
        wire = ratio["wire"]
        cid = ratio["id"]
        out = h.run_hook(
            "01_cp_select",
            regs={
                UC_ARM_REG_R0: 0xAA000001,
                UC_ARM_REG_R1: wire,
                UC_ARM_REG_R2: 0xBB000002,
                UC_ARM_REG_R3: 0xCC000003,
                UC_ARM_REG_R5: GFW_CONFIG,
                UC_ARM_REG_R12: 0xDD000004,
            },
        )
        assert _read_u32(h.mu, GFW_CONFIG + GFW_ASPECT_OFF) == 2
        assert _read_u32(h.mu, 0x0011D000) == cid
        assert out[UC_ARM_REG_R0] == 0xAA000001
        assert out[UC_ARM_REG_R1] == wire
        assert out[UC_ARM_REG_R2] == 0xBB000002
        assert out[UC_ARM_REG_R3] == 0xCC000003
        assert out[UC_ARM_REG_R12] == 0xDD000004

    for stock in range(5):
        h.run_hook("01_cp_select", regs={UC_ARM_REG_R1: stock, UC_ARM_REG_R5: GFW_CONFIG})
        assert _read_u32(h.mu, GFW_CONFIG + GFW_ASPECT_OFF) == stock
        assert _read_u32(h.mu, 0x0011D000) == 0


def test_hooks02_03_04_freeze_capture_clone_real_native_arm_memcpy() -> None:
    h = CPHarness()
    pattern = bytes([(i * 37 + 11) & 0xFF for i in range(GFW_COPY_LEN)])
    h.mu.mem_write(GFW_CONFIG, pattern)

    task0 = h.latch_slot(0, wire=6, req_id=0xCAFE)  # wire 6 -> id 5 (65:24)
    expected_cfg = bytearray(pattern)
    struct.pack_into("<I", expected_cfg, GFW_ASPECT_OFF, 2)
    for offset, size in ((0xF8, 4), (0x104, 6), (0x114, 6)):
        expected_cfg[offset:offset + size] = bytes(size)
    assert bytes(h.mu.mem_read(GFW_SNAPSHOT, GFW_COPY_LEN)) == bytes(expected_cfg)

    task3 = h.task_addr(3)
    h.mu.mem_write(task0 + 0x20, b"\x5A" * 0x1E8)
    _write_u32(h.mu, task0 + TASK_ASPECT_OFF, 2)
    h.run_hook(
        "04_capture_clone_copy",
        regs={
            UC_ARM_REG_R0: task3 + 0x20,
            UC_ARM_REG_R1: task0 + 0x20,
            UC_ARM_REG_R2: 0x1E8,
        },
    )
    assert bytes(h.mu.mem_read(task3 + 0x20, 0x1E8)) == bytes(h.mu.mem_read(task0 + 0x20, 0x1E8))

    _write_u32(h.mu, task3 + TASK_MAIN_FMT, 1)
    h.notify_dim_result = (7008, 4672)
    wh_buf = SCRATCH_BASE + 0x100
    _write_u32(h.mu, STACK_TOP, 0x99887766)
    h.run_hook(
        "08_notify_primary",
        regs={
            UC_ARM_REG_R0: wh_buf,
            UC_ARM_REG_R1: 2,
            UC_ARM_REG_R2: 3,
            UC_ARM_REG_R3: 4,
            UC_ARM_REG_R4: task3,
        },
    )
    assert struct.unpack("<2H", h.mu.mem_read(wh_buf, 4)) == (7008, 2584)

    # Cloning when dst aspect != 2 clears cloned slot
    task4 = h.task_addr(4)
    _write_u32(h.mu, task0 + TASK_ASPECT_OFF, 0)
    h.run_hook(
        "04_capture_clone_copy",
        regs={
            UC_ARM_REG_R0: task4 + 0x20,
            UC_ARM_REG_R1: task0 + 0x20,
            UC_ARM_REG_R2: 0x1E8,
        },
    )
    _write_u32(h.mu, task4 + TASK_MAIN_FMT, 1)
    h.notify_dim_result = (7008, 4672)
    h.run_hook("08_notify_primary", regs={UC_ARM_REG_R0: wh_buf, UC_ARM_REG_R4: task4})
    assert struct.unpack("<2H", h.mu.mem_read(wh_buf, 4)) == (7008, 4672)


@pytest.mark.parametrize("ratio", SPEC["aspect_ratios"], ids=lambda r: f"id{r['id']}_{r['label']}")
@pytest.mark.parametrize("size_idx,size_key,src_dims", SIZE_SPECS, ids=[s[1] for s in SIZE_SPECS])
def test_hooks05_06_08_09_all_18_size_pairs_and_raw_immunity(
    ratio: dict, size_idx: int, size_key: str, src_dims: tuple[int, int]
) -> None:
    h = CPHarness()
    task = h.latch_slot(1, wire=ratio["wire"], req_id=0x2222)
    src_w, src_h = src_dims
    exp_w, exp_h = tuple(ratio["sizes_ff_apsc"][size_idx])
    canvas_w = (src_w + 127) & ~127

    # 1. Hook 05: JPEG Main (+0x6088)
    _write_u32(h.mu, task + TASK_MAIN_FMT, 1)
    _write_u32(h.mu, task + TASK_SUB_FMT, 0)
    _write_geo(h.mu, task + TASK_JPEG_MAIN, canvas_w, src_h, src_w, src_h, 0, 0)
    dst_geo = SCRATCH_BASE + 0x200
    h.run_hook(
        "05_jpeg_main",
        regs={
            UC_ARM_REG_R0: dst_geo,
            UC_ARM_REG_R1: task + TASK_JPEG_MAIN,
            UC_ARM_REG_R2: 12,
            UC_ARM_REG_R4: task,
        },
    )
    _, _, gw, gh, gx, gy = _read_geo(h.mu, dst_geo)
    assert (gw, gh) == (exp_w, exp_h)
    assert gx % 2 == 0 and gy % 2 == 0
    assert gx + gw <= src_w and gy + gh <= src_h

    # 2. Hook 06: JPEG SCN (+0x60ec)
    _write_geo(h.mu, task + TASK_JPEG_SCN, 1664, 1080, 1616, 1080)
    dst_scn = SCRATCH_BASE + 0x240
    h.run_hook(
        "06_jpeg_scn",
        regs={
            UC_ARM_REG_R0: dst_scn,
            UC_ARM_REG_R1: task + TASK_JPEG_SCN,
            UC_ARM_REG_R2: 12,
            UC_ARM_REG_R4: task,
        },
    )
    _, _, sw, sh, sx, sy = _read_geo(h.mu, dst_scn)
    scn_dims = ((1616, 568), (1616, 600), (1344, 1080), (1264, 1080), (1616, 696), (1616, 688))
    assert (sw, sh) == scn_dims[ratio["id"] - 4]
    assert sw % 2 == 0 and sh % 2 == 0 and sx % 2 == 0 and sy % 2 == 0
    assert sx + sw <= 1616 and sy + sh <= 1080

    # 3. Hook 08 & 09: Notify primary (JPEG) & secondary (HEIF fmt=4)
    h.notify_dim_result = (src_w, src_h)
    wh_buf = SCRATCH_BASE + 0x280
    _write_u32(h.mu, STACK_TOP, 0xDEADBEEF)
    h.run_hook("08_notify_primary", regs={UC_ARM_REG_R0: wh_buf, UC_ARM_REG_R4: task})
    assert struct.unpack("<2H", h.mu.mem_read(wh_buf, 4)) == (exp_w, exp_h)
    assert h.stub_calls[-1]["fn"] == "notify_dim"
    assert h.stub_calls[-1]["arg5"] == 0xDEADBEEF

    _write_u32(h.mu, task + TASK_MAIN_FMT, 0)
    _write_u32(h.mu, task + TASK_SUB_FMT, 4)
    _write_u32(h.mu, STACK_TOP, 0x55667788)
    h.run_hook("09_notify_secondary", regs={UC_ARM_REG_R0: wh_buf, UC_ARM_REG_R4: task})
    assert struct.unpack("<2H", h.mu.mem_read(wh_buf, 4)) == (exp_w, exp_h)
    assert h.stub_calls[-1]["arg5"] == 0x55667788

    # 4. RAW immunity (main_fmt=0, sub_fmt=0)
    _write_u32(h.mu, task + TASK_MAIN_FMT, 0)
    _write_u32(h.mu, task + TASK_SUB_FMT, 0)
    h.run_hook(
        "05_jpeg_main",
        regs={
            UC_ARM_REG_R0: dst_geo,
            UC_ARM_REG_R1: task + TASK_JPEG_MAIN,
            UC_ARM_REG_R2: 12,
            UC_ARM_REG_R4: task,
        },
    )
    assert _read_geo(h.mu, dst_geo)[2:4] == (src_w, src_h)
    h.run_hook("08_notify_primary", regs={UC_ARM_REG_R0: wh_buf, UC_ARM_REG_R4: task})
    assert struct.unpack("<2H", h.mu.mem_read(wh_buf, 4)) == (src_w, src_h)


def test_hook07_thumbnail_160x120_crop_and_centering() -> None:
    h = CPHarness()
    task = h.latch_slot(2, wire=5, req_id=0x3333)  # wire 5 -> id 4 (17:6)
    _write_u32(h.mu, task + TASK_MAIN_FMT, 1)
    _write_u32(h.mu, task + TASK_FLAGS_OFF, 0)

    dst = SCRATCH_BASE + 0x1000
    inp = dst - 0xBC
    outp = dst - 0x34
    h.mu.mem_write(dst, b"\xFF" * 0x20)
    h.mu.mem_write(inp, struct.pack("<10H", 1920, 1280, 0, 0, 1920, 1280, 0, 0, 1920, 1280))
    h.mu.mem_write(outp, struct.pack("<10H", 160, 120, 0, 0, 160, 120, 0, 0, 160, 120))

    h.run_hook("07_thm_clear", regs={UC_ARM_REG_R0: dst, UC_ARM_REG_R1: 0x20, UC_ARM_REG_R4: task})
    assert bytes(h.mu.mem_read(dst, 0x20)) == b"\x00" * 0x20
    in_u16 = struct.unpack("<10H", h.mu.mem_read(inp, 20))
    out_u16 = struct.unpack("<10H", h.mu.mem_read(outp, 20))
    assert in_u16[4] == in_u16[8] == 1920
    assert in_u16[5] == in_u16[9] < 1280
    assert in_u16[3] % 2 == 0 and in_u16[3] > 0
    fw, fh = out_u16[8], out_u16[9]
    assert fw == 160 and 50 <= fh <= 60 and fw % 4 == 0 and fh % 2 == 0
    assert out_u16[6] == (160 - fw) // 2
    assert out_u16[7] == (120 - fh) // 2

    # flags & 4 skips thumbnail rewrite
    _write_u32(h.mu, task + TASK_FLAGS_OFF, 4)
    h.mu.mem_write(outp, struct.pack("<10H", 160, 120, 0, 0, 160, 120, 0, 0, 160, 120))
    h.run_hook("07_thm_clear", regs={UC_ARM_REG_R0: dst, UC_ARM_REG_R1: 0x20, UC_ARM_REG_R4: task})
    assert struct.unpack("<10H", h.mu.mem_read(outp, 20))[8:10] == (160, 120)


def test_hook10_heif_packet_0x23c_three_geometries() -> None:
    h = CPHarness()
    task = h.latch_slot(3, wire=10, req_id=0x4444)  # wire 10 -> id 9 (2.35:1)
    _write_u32(h.mu, task + TASK_MAIN_FMT, 4)
    _write_u32(h.mu, task + TASK_SUB_FMT, 0)

    src = task + TASK_HEIF_UNION
    dst = SCRATCH_BASE + 0x2000
    h.mu.mem_write(src, b"\x00" * 0x23C)
    _write_geo(h.mu, src + 0xCC, 7040, 4672, 7008, 4672, 0, 0)
    _write_geo(h.mu, src + 0xEC, 1920, 1280, 1920, 1280, 0, 0)
    _write_geo(h.mu, src + 0x10C, 1664, 1080, 1616, 1080, 0, 0)

    h.run_hook(
        "10_heif_packet",
        regs={
            UC_ARM_REG_R0: dst,
            UC_ARM_REG_R1: src,
            UC_ARM_REG_R2: 0x23C,
            UC_ARM_REG_R4: task,
        },
    )
    exp_235_L = tuple(SPEC["aspect_ratios"][5]["sizes_ff_apsc"][0])  # (7008, 2984)
    assert _read_geo(h.mu, dst + 0xCC)[2:4] == exp_235_L
    aux1 = _read_geo(h.mu, dst + 0xEC)
    aux2 = _read_geo(h.mu, dst + 0x10C)
    assert aux1[2] == 1920 and aux1[3] < 1000 and aux1[5] > 0
    assert aux2[2] == 1616 and aux2[3] < 800 and aux2[5] > 0


def test_notify_retirement_and_pool_reset_lifecycle() -> None:
    h = CPHarness()
    t0 = h.latch_slot(0, wire=7, req_id=0xA1)
    t1 = h.latch_slot(1, wire=8, req_id=0xA2)  # id 7 = 7:6 -> (5456, 4672)
    t2 = h.latch_slot(2, wire=9, req_id=0xA3)

    out11 = h.run_hook("11_notify_release", regs={UC_ARM_REG_R4: t0, UC_ARM_REG_R5: 0x9999})
    assert out11[UC_ARM_REG_R5] == 0x5B24

    # Replay the stock manager release with r1 equal to an unrelated live task.
    # The native callee accepts just the pool and may leave r1 unspecified.
    h.mu.reg_write(UC_ARM_REG_R0, POOL_ADDR)
    h.mu.reg_write(UC_ARM_REG_R1, t1)
    h.mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    h.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
    h.mu.emu_start(0x00B0F8AB, 0x00B0F8AE, count=10000)
    assert h.mu.reg_read(UC_ARM_REG_PC) == 0x00B0F8AE
    assert h.mu.reg_read(UC_ARM_REG_R0) == 1
    _write_u32(h.mu, t1 + TASK_MAIN_FMT, 1)
    h.notify_dim_result = (7008, 4672)
    wh = SCRATCH_BASE + 0x300
    h.run_hook("08_notify_primary", regs={UC_ARM_REG_R0: wh, UC_ARM_REG_R4: t1})
    assert struct.unpack("<2H", h.mu.mem_read(wh, 4)) == (5456, 4672)

    h.run_hook("11_notify_release", regs={UC_ARM_REG_R4: t1})
    h.run_hook("08_notify_primary", regs={UC_ARM_REG_R0: wh, UC_ARM_REG_R4: t1})
    assert struct.unpack("<2H", h.mu.mem_read(wh, 4)) == (7008, 4672)

    target_word = SCRATCH_BASE + 0x320
    _write_u32(h.mu, target_word, 0xDEADBEEF)
    nzcv = 0xB0000000  # N=1, Z=0, C=1, V=1
    out13 = h.run_hook(
        "13_pool_reset",
        regs={
            UC_ARM_REG_R0: target_word,
            UC_ARM_REG_R1: 0x11111111,
            UC_ARM_REG_R2: 0x22222222,
            UC_ARM_REG_R3: 0x33333333,
            UC_ARM_REG_R4: 0x44444444,
            UC_ARM_REG_R9: POOL_ADDR,
            UC_ARM_REG_R12: 0xCCCCCCCC,
        },
        cpsr_flags=nzcv,
    )
    assert _read_u32(h.mu, target_word) == 0
    assert out13[UC_ARM_REG_R2] == 0
    assert out13[UC_ARM_REG_R0] == target_word
    assert out13[UC_ARM_REG_R1] == 0x11111111
    assert out13[UC_ARM_REG_R3] == 0x33333333
    assert out13[UC_ARM_REG_R4] == 0x44444444
    assert out13[UC_ARM_REG_R12] == 0xCCCCCCCC
    # Restored APSR (C=1, V=1) followed by replayed `movs r2, #0` (sets Z=1, clears N)
    assert (out13[UC_ARM_REG_CPSR] & 0xF0000000) == 0x70000000

    _write_u32(h.mu, t2 + TASK_MAIN_FMT, 1)
    h.run_hook("08_notify_primary", regs={UC_ARM_REG_R0: wh, UC_ARM_REG_R4: t2})
    assert struct.unpack("<2H", h.mu.mem_read(wh, 4)) == (7008, 4672)


@pytest.mark.parametrize("hook_id,task_reg,wire", [
    ("14_prerev_1005", UC_ARM_REG_R4, 9),   # id 8 (21:9), caller uses r4
    ("15_prerev_1012", UC_ARM_REG_R10, 7),  # id 6 (5:4), caller uses r10
])
def test_hooks14_15_prereview_1005_and_1012(hook_id: str, task_reg: int, wire: int) -> None:
    h = CPHarness()
    task = h.latch_slot(4, wire=wire, req_id=0x5555)
    packed_wh = 1920 | (1280 << 16)
    init_args = [0, 1, 2, 3, 4, packed_wh, packed_wh, packed_wh, 0, packed_wh]
    h.mu.mem_write(STACK_TOP, struct.pack("<10I", *init_args))

    other_reg = UC_ARM_REG_R10 if task_reg == UC_ARM_REG_R4 else UC_ARM_REG_R4
    h.run_hook(
        hook_id,
        regs={
            UC_ARM_REG_R0: 0x1010,
            UC_ARM_REG_R1: 0x2020,
            UC_ARM_REG_R2: 0x3030,
            UC_ARM_REG_R3: 0x4040,
            UC_ARM_REG_R12: 0x5050,
            task_reg: task,
            other_reg: h.task_addr(7),
        },
        sp=STACK_TOP,
    )
    cap = h.prereview_captured
    assert cap is not None
    assert (cap["r0"], cap["r1"], cap["r2"], cap["r3"], cap["r12"]) == (
        0x1010, 0x2020, 0x3030, 0x4040, 0x5050
    )
    assert cap["args"][5] == cap["args"][7] == cap["args"][9]
    cw = cap["args"][7] & 0xFFFF
    ch = cap["args"][7] >> 16
    cx = cap["args"][8] & 0xFFFF
    cy = cap["args"][8] >> 16
    assert (cw, ch) != (1920, 1280)
    if wire == 9:
        assert cw == 1920 and ch < 900 and cx == 0 and cy > 0
    else:
        assert ch == 1280 and cw < 1700 and cy == 0 and cx > 0


def test_cp_boot_map_wrapper_surgical_wx_and_bss_zero() -> None:
    h = CPHarness()
    mu = h.mu
    # Map MMU ctx RAM (0x01a93d44) and L1/L2 page-table RAM (0x01b88000..)
    mu.mem_map(0x01A90000, 0x00010000, UC_PROT_ALL)
    mu.mem_map(0x01B88000, 0x00080000, UC_PROT_ALL)
    _write_u32(mu, 0x0012815C, 0x01B88000)
    _write_u32(mu, 0x00128168, 0x01B8C000)
    _write_u32(mu, 0x0120A000, 0)
    _write_u32(mu, 0x0120A004, 0x01B8C000)
    _write_u32(mu, 0x0120A008, 0)
    # Verify 0x0061c424 (invoked only when arg5 == 1) is NEVER entered!
    inv_calls: list[int] = []
    mu.hook_add(UC_HOOK_CODE, lambda uc, addr, sz, ud: inv_calls.append(addr), begin=0x0061C424, end=0x0061C424)
    mu.mem_write(0x0061C424, b"\xf0\x00\xf0\xe7")  # ARM udf #0

    # Dirty .bss canary at 0x0011d000 and record original .text_cave bytes at 0x0011b800
    cave_before = bytes(mu.mem_read(0x0011B800, 64))
    mu.mem_write(0x0011D000, b"\xAA" * 0x400)

    # 1. Initialize MMU context via real native ARM function 0x00619f54(0x01a93d44)
    mu.reg_write(UC_ARM_REG_CPSR, 0x13)  # ARM SVC mode
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_LR, STOP_ADDR)
    mu.reg_write(UC_ARM_REG_R0, 0x01A93D44)
    mu.emu_start(0x00619F54, STOP_ADDR, timeout=2_000_000, count=200_000)
    assert mu.reg_read(UC_ARM_REG_PC) == STOP_ADDR

    # 2. Replay BOOT call site 0x00610b44 -> bl cp_boot_map_wrapper (RW- 0xc, arg5=0, arg6=-1)
    mu.mem_write(STACK_TOP - 16, struct.pack("<3I", 0xC, 0, 0xFFFFFFFF))
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP - 16)
    mu.reg_write(UC_ARM_REG_R0, 0x01A93D44)
    mu.reg_write(UC_ARM_REG_R1, 0x00108000)
    mu.reg_write(UC_ARM_REG_R2, 0x00020000)
    mu.reg_write(UC_ARM_REG_R3, 0x00108000)
    mu.reg_write(UC_ARM_REG_R4, 0xC)
    mu.reg_write(UC_ARM_REG_R5, 0)
    mu.reg_write(UC_ARM_REG_R6, 0xFFFFFFFF)
    mu.emu_start(0x00610B44, 0x00610B48, timeout=2_000_000, count=200_000)
    assert mu.reg_read(UC_ARM_REG_PC) == 0x00610B48
    assert mu.reg_read(UC_ARM_REG_R0) == 0
    assert inv_calls == [], "cp_boot_map_wrapper must pass arg5=0 and never invoke 0x0061c424"

    # Verify .bss [0x0011d000, 0x0011d400) was zeroed while .text_cave stays intact
    assert bytes(mu.mem_read(0x0011D000, 0x400)) == b"\x00" * 0x400
    assert bytes(mu.mem_read(0x0011B800, 64)) == cave_before

    # Inspect L2 page table for 1 MiB VA slot 1 (0x00100000..0x001fffff)
    l1_1 = _read_u32(mu, 0x01B88000 + 4)
    assert (l1_1 & 0x3) == 1, f"expected coarse L2 table at L1[1], got 0x{l1_1:08x}"
    l2_base = l1_1 & ~0x3FF
    assert l2_base >= 0x01B8C000
    for page in range(0x108, 0x128):
        pte = _read_u32(mu, l2_base + (page & 0xFF) * 4)
        ap2 = (pte >> 9) & 1
        xn = pte & 1
        if page in (0x11B, 0x11C):
            assert (ap2, xn) == (1, 0), f"page 0x{page:03x} expected R-X (1,0), got ({ap2},{xn})"
        else:
            assert (ap2, xn) == (0, 1), f"page 0x{page:03x} expected RW- (0,1), got ({ap2},{xn})"

    # 3. Replay STACK mapping call (0x02b00000, +0x200000, RW- 0xc) through same wrapper
    mu.mem_write(STACK_TOP - 16, struct.pack("<3I", 0xC, 0, 0xFFFFFFFF))
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP - 16)
    mu.reg_write(UC_ARM_REG_R0, 0x01A93D44)
    mu.reg_write(UC_ARM_REG_R1, 0x02B00000)
    mu.reg_write(UC_ARM_REG_R2, 0x00200000)
    mu.reg_write(UC_ARM_REG_R3, 0x02B00000)
    mu.emu_start(0x00610B44, 0x00610B48, timeout=2_000_000, count=200_000)
    assert mu.reg_read(UC_ARM_REG_R0) == 0
    for sec_idx in (0x2B, 0x2C):
        sec = _read_u32(mu, 0x01B88000 + sec_idx * 4)
        assert (sec & 0x3) == 2
        ap2 = (sec >> 15) & 1
        xn = (sec >> 4) & 1
        assert (ap2, xn) == (0, 1), f"STACK L1[{sec_idx:#x}] expected RW- (0,1), got ({ap2},{xn})"
