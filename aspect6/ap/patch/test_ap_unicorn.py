#!/usr/bin/env python3
"""AArch64 Unicorn verification for Sony A7C II 2.01 patched appFw.so (Aspect6).

Loads real segments & hook pages from aspect6/ap/out/appFw.so and exercises:
  1. ELF64 PHDR/section/Leaf33/reloc/custom-look invariants
  2. state.c cold restore, select, before_apply, menu_commit & /setting persistence
  3. menu.c option/parent/alias registration (incl. ASLR +0x58/+0x98 sync), gate, size alias, native domain, list text
  4. serializer_hook ([x29, #0x74]) & serializer_send (CP wire 5..10 vs stock 0..3)
  5. preview.c/S bind/rotation capacity guards, capability override (0x3c/0x2d), producer+disp_gate, guide_update, destructor
  6. selection/fn38/fn76 create capacity guards, landscape/portrait bar geometry, 9-rect Sprite drawing
  7. fit.c/S AutoReview 3:2 box fitting (explicit mode byte4=0, 4px/2px alignment) + still_size.S all 18 (w,h) pairs
"""
from __future__ import annotations

import hashlib
import json
from io import BytesIO
from pathlib import Path, PurePosixPath
import struct
import subprocess
import sys
import tempfile

import pytest
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_D0,
    UC_ARM64_REG_FP,
    UC_ARM64_REG_FPCR,
    UC_ARM64_REG_FPSR,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_Q0,
    UC_ARM64_REG_Q1,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_W1,
    UC_ARM64_REG_W2,
    UC_ARM64_REG_W3,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X24,
)

AP_DIR = Path(__file__).resolve().parents[1]
WORKSPACE = AP_DIR.parents[1]
SPEC_PATH = WORKSPACE / "aspect6/config/aspect6_spec.json"
LIVE_SO = WORKSPACE / "backups/gate1_live_20261123_full_primary/original/appFw.so"
PATCHED_SO = AP_DIR / "out/appFw.so"
MANIFEST_PATH = AP_DIR / "out/ap_patch_manifest.json"
RE_MAP_PATH = AP_DIR / "re/ap_a7c2_201_map.json"

SPEC = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
MANIFEST = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
RE_MAP = json.loads(RE_MAP_PATH.read_text(encoding="utf-8"))
PATCHED_BYTES = PATCHED_SO.read_bytes()
SYMS = {k: int(v, 16) for k, v in MANIFEST["symbols"].items()}
NATIVE = {k: int(v, 16) for k, v in RE_MAP["native_symbols"].items()}
HOOKS = {h["id"]: int(h["va"], 16) for h in MANIFEST["hooks"]}
NATIVE_STILL_FORMAT_SEND = 0x035358B8

SCRATCH_BASE = 0x10000000
STACK_BASE = 0x20000000
STACK_SIZE = 0x00020000
STACK_TOP = STACK_BASE + STACK_SIZE - 0x400
STOP_ADDR = 0x30000000
VFS_FD = 7


def _u32(mu: Uc, addr: int) -> int:
    return struct.unpack("<I", mu.mem_read(addr, 4))[0]


def _w32(mu: Uc, addr: int, val: int) -> None:
    mu.mem_write(addr, struct.pack("<I", val & 0xFFFFFFFF))


def _u64(mu: Uc, addr: int) -> int:
    return struct.unpack("<Q", mu.mem_read(addr, 8))[0]


def _w64(mu: Uc, addr: int, val: int) -> None:
    mu.mem_write(addr, struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))


def _read_cstr(mu: Uc, addr: int, limit: int = 128) -> str:
    raw = bytes(mu.mem_read(addr, limit))
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


class APHarness:
    """AArch64 Unicorn harness loading real segments from patched appFw.so."""

    def __init__(self, *, real_guide_producer: bool = False) -> None:
        self.mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        # Enable FP/SIMD (CPACR_EL1.FPEN = 0b11)
        self.mu.reg_write(UC_ARM64_REG_CPACR_EL1, 0x300000)

        # Map RX/hook range 0x01650000..0x03560000 (31.06 MiB) from real patched appFw.so
        self.mu.mem_map(0x01650000, 0x01F10000, UC_PROT_ALL)
        self.mu.mem_write(0x01650000, PATCHED_BYTES[0x01650000:0x03560000])

        # Map PHDR[1] (RX 0x051a8000, 0x8000) + PHDR[2] (RW 0x051b0000, 0x2000)
        self.mu.mem_map(0x051A8000, 0x0000C000, UC_PROT_ALL)
        self.mu.mem_write(0x051A8000, PATCHED_BYTES[0x5F58000:0x5F60000])
        self.mu.mem_write(0x051B0000, PATCHED_BYTES[0x5F60000:0x5F61000])
        self.mu.mem_write(0x051B1000, b"\x00" * 0x1000)

        # Map native_option_table page (0x05993000) & Leaf 33 page (0x05a5e000)
        self.mu.mem_map(0x05993000, 0x1000, UC_PROT_ALL)
        self.mu.mem_write(0x05993000, PATCHED_BYTES[0x5983000:0x5984000])
        self.mu.mem_map(0x05A5E000, 0x1000, UC_PROT_ALL)
        self.mu.mem_write(0x05A5E000, PATCHED_BYTES[0x5A4E000:0x5A4F000])

        self.mu.mem_map(SCRATCH_BASE, 0x00200000, UC_PROT_ALL)
        self.mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        self.mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)
        _w32(self.mu, STOP_ADDR, 0xD65F03C0)  # ret

        # Stub state
        self.vfs: dict[str, bytes] = {}
        self.open_fds: dict[int, tuple[str, int, int, bytearray]] = {}
        self.native_aspect: int = 0
        self.native_commits: list[int] = []
        self.reg_calls: dict[str, list[bytes]] = {
            "opt": [], "parent": [],
            "pri_fwd": [], "pri_rev": [], "fwd": [], "rev": [],
        }
        self.call_log: list[dict] = []
        self.model_vals = {
            "yuv_x": 0, "yuv_y": 0, "yuv_w": 640, "yuv_h": 480,
            "output": 0, "panel": 2, "mode": 2, "still_aspect": 0,
            "orientation": 0, "mapping": 0,
        }
        # Reserve SCRATCH pages for model getter targets (+0x1000..+0x1280) and stub widgets/vtable
        self.getter_addrs = {
            "yuv_x": SCRATCH_BASE + 0x1000,
            "yuv_y": SCRATCH_BASE + 0x1010,
            "yuv_w": SCRATCH_BASE + 0x1020,
            "yuv_h": SCRATCH_BASE + 0x1030,
            "output": SCRATCH_BASE + 0x1040,
            "panel": SCRATCH_BASE + 0x1050,
            "mode": SCRATCH_BASE + 0x1060,
            "still_aspect": SCRATCH_BASE + 0x1070,
            "orientation": SCRATCH_BASE + 0x1080,
            "mapping": SCRATCH_BASE + 0x1090,
        }
        self.sync_model_getters()
        self.sprite_calls: list[dict] = []
        self.guide_rects: list[tuple[int, tuple[int, int, int, int]]] = []
        self.vtable_mode_calls: list[tuple[int, int]] = []
        self.list_model_ptr = SCRATCH_BASE + 0x20000
        self.stub_ret_overrides: dict[int, int] = {}

        self._install_stubs(real_guide_producer=real_guide_producer)

    def sync_model_getters(self) -> None:
        for k, addr in self.getter_addrs.items():
            _w32(self.mu, addr, self.model_vals[k])

    def _install_stubs(self, *, real_guide_producer: bool) -> None:
        # Place single `ret` (0xd65f03c0) at every mocked native stub entry so hooks return naturally!
        stub_addrs = [
            NATIVE["native_aspect_get"],
            NATIVE["native_aspect_set"],
            NATIVE["native_aspect_commit"],
            NATIVE["native_open"],
            NATIVE["native_read"],
            NATIVE["native_write"],
            NATIVE["native_close"],
            NATIVE["native_fsync"],
            NATIVE["native_rename"],
            NATIVE["native_option_register"],
            NATIVE["native_option_parent_register"],
            NATIVE["native_option_alias_pri_fwd_register"],
            NATIVE["native_option_alias_pri_rev_register"],
            NATIVE["native_option_alias_fwd_register"],
            NATIVE["native_option_alias_rev_register"],
            NATIVE["native_list_body"],
            NATIVE["native_size_alias_body"],
            NATIVE["native_option_apply_body"],
            NATIVE["native_option_gate_body"],
            NATIVE["native_guide_producer"],
            NATIVE["native_guide_producer_body"],
            NATIVE["native_still_display_allow"],
            NATIVE["native_still_display_deny"],
            NATIVE["native_capability_first_body"],
            NATIVE["native_capability_second_body"],
            NATIVE["native_guide_update_body"],
            NATIVE["native_guide_destructor_body"],
            NATIVE["native_guide_fit"],
            NATIVE["native_guide_portrait"],
            NATIVE["native_model_lock"],
            NATIVE["native_model_unlock"],
            NATIVE["native_yuv_x"],
            NATIVE["native_yuv_y"],
            NATIVE["native_yuv_w"],
            NATIVE["native_yuv_h"],
            NATIVE["native_output"],
            NATIVE["native_panel_aspect"],
            NATIVE["native_mode"],
            NATIVE["native_still_aspect"],
            NATIVE["native_orientation"],
            NATIVE["native_display_mapping"],
            NATIVE["native_selection_widget_position"],
            NATIVE["native_selection_rect_position"],
            NATIVE["native_selection_rect_size"],
            NATIVE["native_selection_rect_color"],
            NATIVE["native_selection_widget_mode"],
            NATIVE["native_review_layout"],
            NATIVE["native_still_size_body"],
            SCRATCH_BASE + 0x5000,  # indirect BLR x8 screen create stub
            SCRATCH_BASE + 0x5100,  # widget vtable[0x30] setMode stub
            SCRATCH_BASE + 0x5200,  # indirect BLR x2 refresh stub
        ]
        if real_guide_producer:
            for name in (
                "native_guide_producer", "native_guide_producer_body",
                "native_still_display_allow", "native_still_display_deny",
                "native_guide_fit",
            ):
                stub_addrs.remove(NATIVE[name])
            # Model a missing native marker lookup. Let the real producer
            # execute its branch, parameter stores, and stack epilogue.
            for addr in (0x023E68E4, 0x023E6B0C, 0x023E6D34, 0x023E63EC, 0x023E638C, 0x023E632C):
                _w32(self.mu, addr, 0xD65F03C0)
            for addr in (0x023E64AC, 0x023E64E4):
                self.mu.mem_write(addr, struct.pack("<II", 0xAA1F03E0, 0xD65F03C0))
            self.mu.mem_map(0x0374D000, 0x1000, UC_PROT_ALL)
            self.mu.mem_write(0x0374D000, PATCHED_BYTES[0x0374D000:0x0374E000])
            stub_addrs.append(0x017D07D8)
        ret_insn = struct.pack("<I", 0xD65F03C0)
        for a in stub_addrs:
            self.mu.mem_write(a, ret_insn)

        # Notice: `aspect_preview_before_apply`, `aspect_ap_option_apply` etc. execute displaced prologue
        # (`stp x29, x30, [sp, #-32]!`) BEFORE branching to `native_*_body`! Fix stack on return in stub hook!
        def on_code(uc: Uc, addr: int, size: int, ud: object) -> None:
            if addr == NATIVE["native_aspect_get"]:
                uc.reg_write(UC_ARM64_REG_W0, self.native_aspect)
            elif addr == NATIVE["native_aspect_set"]:
                self.native_aspect = uc.reg_read(UC_ARM64_REG_W0)
            elif addr == NATIVE["native_aspect_commit"]:
                self.native_commits.append(uc.reg_read(UC_ARM64_REG_W0))
            elif addr == NATIVE["native_open"]:
                path = _read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
                flags = uc.reg_read(UC_ARM64_REG_W1)
                if path == "/setting":
                    self.open_fds[VFS_FD] = (path, 0, flags, bytearray())
                    uc.reg_write(UC_ARM64_REG_W0, VFS_FD)
                elif flags & 0x40:  # O_CREAT
                    self.open_fds[VFS_FD] = (path, 0, flags, bytearray())
                    uc.reg_write(UC_ARM64_REG_W0, VFS_FD)
                elif path in self.vfs:
                    self.open_fds[VFS_FD] = (path, 0, flags, bytearray(self.vfs[path]))
                    uc.reg_write(UC_ARM64_REG_W0, VFS_FD)
                else:
                    uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
            elif addr == NATIVE["native_read"]:
                fd = uc.reg_read(UC_ARM64_REG_W0)
                buf = uc.reg_read(UC_ARM64_REG_X1)
                cnt = uc.reg_read(UC_ARM64_REG_X2)
                if fd not in self.open_fds:
                    uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
                else:
                    p, pos, fl, data = self.open_fds[fd]
                    chunk = bytes(data[pos : pos + cnt])
                    uc.mem_write(buf, chunk)
                    self.open_fds[fd] = (p, pos + len(chunk), fl, data)
                    uc.reg_write(UC_ARM64_REG_X0, len(chunk))
            elif addr == NATIVE["native_write"]:
                fd = uc.reg_read(UC_ARM64_REG_W0)
                buf = uc.reg_read(UC_ARM64_REG_X1)
                cnt = uc.reg_read(UC_ARM64_REG_X2)
                p, pos, fl, data = self.open_fds[fd]
                chunk = bytes(uc.mem_read(buf, cnt))
                data.extend(chunk)
                self.open_fds[fd] = (p, pos + cnt, fl, data)
                uc.reg_write(UC_ARM64_REG_X0, cnt)
            elif addr == NATIVE["native_close"]:
                fd = uc.reg_read(UC_ARM64_REG_W0)
                p, _, fl, data = self.open_fds.pop(fd)
                if fl & 0x40:
                    self.vfs[p] = bytes(data)
                uc.reg_write(UC_ARM64_REG_W0, 0)
            elif addr == NATIVE["native_fsync"]:
                uc.reg_write(UC_ARM64_REG_W0, 0)
            elif addr == NATIVE["native_rename"]:
                src = _read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
                dst = _read_cstr(uc, uc.reg_read(UC_ARM64_REG_X1))
                self.vfs[dst] = self.vfs.pop(src)
                uc.reg_write(UC_ARM64_REG_W0, 0)
            elif addr in (
                NATIVE["native_option_register"],
                NATIVE["native_option_parent_register"],
                NATIVE["native_option_alias_pri_fwd_register"],
                NATIVE["native_option_alias_pri_rev_register"],
                NATIVE["native_option_alias_fwd_register"],
                NATIVE["native_option_alias_rev_register"],
            ):
                key = {
                    NATIVE["native_option_register"]: "opt",
                    NATIVE["native_option_parent_register"]: "parent",
                    NATIVE["native_option_alias_pri_fwd_register"]: "pri_fwd",
                    NATIVE["native_option_alias_pri_rev_register"]: "pri_rev",
                    NATIVE["native_option_alias_fwd_register"]: "fwd",
                    NATIVE["native_option_alias_rev_register"]: "rev",
                }[addr]
                b = uc.reg_read(UC_ARM64_REG_X1)
                e = uc.reg_read(UC_ARM64_REG_X2)
                self.reg_calls[key].append(bytes(uc.mem_read(b, max(0, e - b))))
            elif addr == NATIVE["native_list_body"]:
                # Balance `sub sp, sp, #0x830` replayed before branch; simulate native 10-row list build
                uc.reg_write(UC_ARM64_REG_SP, uc.reg_read(UC_ARM64_REG_SP) + 0x830)
                _w32(uc, self.list_model_ptr + 0xD30, 10)
            elif addr == NATIVE["native_size_alias_body"]:
                uc.reg_write(UC_ARM64_REG_W0, uc.reg_read(UC_ARM64_REG_W0) + 100)
            elif addr == NATIVE["native_option_apply_body"]:
                # Undo replayed `stp x29, x30, [sp, #-32]!`
                sp = uc.reg_read(UC_ARM64_REG_SP)
                x29, x30 = struct.unpack("<QQ", uc.mem_read(sp, 16))
                uc.reg_write(UC_ARM64_REG_FP, x29)
                uc.reg_write(UC_ARM64_REG_LR, x30)
                uc.reg_write(UC_ARM64_REG_SP, sp + 32)
                self.call_log.append({"fn": "option_apply", "w1": uc.reg_read(UC_ARM64_REG_W1)})
            elif addr == NATIVE["native_option_gate_body"]:
                sp = uc.reg_read(UC_ARM64_REG_SP)
                x29, x30 = struct.unpack("<QQ", uc.mem_read(sp, 16))
                uc.reg_write(UC_ARM64_REG_FP, x29)
                uc.reg_write(UC_ARM64_REG_LR, x30)
                uc.reg_write(UC_ARM64_REG_SP, sp + 32)
                uc.reg_write(UC_ARM64_REG_W0, 0x77)
            elif addr in (
                NATIVE["native_guide_producer"],
                NATIVE["native_guide_producer_body"],
                NATIVE["native_still_display_allow"],
                NATIVE["native_still_display_deny"],
                NATIVE["native_capability_first_body"],
                NATIVE["native_capability_second_body"],
                NATIVE["native_guide_fit"],
                NATIVE["native_guide_portrait"],
            ):
                d0 = struct.unpack("<d", struct.pack("<Q", uc.reg_read(UC_ARM64_REG_D0)))[0]
                self.call_log.append({"fn": hex(addr), "x0": uc.reg_read(UC_ARM64_REG_X0), "d0": d0})
                if addr == NATIVE["native_still_display_allow"]:
                    uc.reg_write(UC_ARM64_REG_W0, 111)
                elif addr == NATIVE["native_still_display_deny"]:
                    uc.reg_write(UC_ARM64_REG_W0, 222)
                elif addr in (NATIVE["native_capability_first_body"], NATIVE["native_capability_second_body"]):
                    sp = uc.reg_read(UC_ARM64_REG_SP)
                    x29, x30 = struct.unpack("<QQ", uc.mem_read(sp, 16))
                    uc.reg_write(UC_ARM64_REG_FP, x29)
                    uc.reg_write(UC_ARM64_REG_LR, x30)
                    uc.reg_write(UC_ARM64_REG_SP, sp + 32)
                    uc.reg_write(UC_ARM64_REG_W0, 0)
            elif addr in (NATIVE["native_guide_update_body"], NATIVE["native_guide_destructor_body"]):
                sp = uc.reg_read(UC_ARM64_REG_SP)
                x29, x30 = struct.unpack("<QQ", uc.mem_read(sp, 16))
                uc.reg_write(UC_ARM64_REG_FP, x29)
                uc.reg_write(UC_ARM64_REG_LR, x30)
                uc.reg_write(UC_ARM64_REG_SP, sp + 32)
                self.call_log.append({"fn": "guide_native" if addr == NATIVE["native_guide_update_body"] else "guide_dtor_native"})
            elif addr == NATIVE["native_still_size_body"]:
                sp = uc.reg_read(UC_ARM64_REG_SP)
                x29, x30 = struct.unpack("<QQ", uc.mem_read(sp, 16))
                uc.reg_write(UC_ARM64_REG_FP, x29)
                uc.reg_write(UC_ARM64_REG_LR, x30)
                uc.reg_write(UC_ARM64_REG_SP, sp + 16)
                uc.reg_write(UC_ARM64_REG_W0, 99)
            elif addr == NATIVE["native_yuv_x"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["yuv_x"])
            elif addr == NATIVE["native_yuv_y"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["yuv_y"])
            elif addr == NATIVE["native_yuv_w"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["yuv_w"])
            elif addr == NATIVE["native_yuv_h"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["yuv_h"])
            elif addr == NATIVE["native_output"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["output"])
            elif addr == NATIVE["native_panel_aspect"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["panel"])
            elif addr == NATIVE["native_mode"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["mode"])
            elif addr == NATIVE["native_still_aspect"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["still_aspect"])
            elif addr == NATIVE["native_orientation"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["orientation"])
            elif addr == NATIVE["native_display_mapping"]:
                uc.reg_write(UC_ARM64_REG_X0, self.getter_addrs["mapping"])
            elif addr == NATIVE["native_selection_rect_position"]:
                x, y = struct.unpack("<ff", uc.mem_read(uc.reg_read(UC_ARM64_REG_X2), 8))
                self.sprite_calls.append({"op": "pos", "idx": uc.reg_read(UC_ARM64_REG_W1), "x": x, "y": y})
            elif addr == NATIVE["native_selection_rect_size"]:
                # AAPCS64 passes (float w, float h) in (s0, s1) -> low 32 bits of Q0 and Q1
                q0 = uc.reg_read(UC_ARM64_REG_Q0)
                q1 = uc.reg_read(UC_ARM64_REG_Q1)
                w = struct.unpack("<f", struct.pack("<I", q0 & 0xFFFFFFFF))[0]
                h = struct.unpack("<f", struct.pack("<I", q1 & 0xFFFFFFFF))[0]
                self.sprite_calls.append({"op": "size", "idx": uc.reg_read(UC_ARM64_REG_W1), "w": w, "h": h})
            elif addr == NATIVE["native_selection_rect_color"]:
                c = _u32(uc, uc.reg_read(UC_ARM64_REG_X2))
                self.sprite_calls.append({"op": "color", "idx": uc.reg_read(UC_ARM64_REG_W1), "color": c})
            elif addr == NATIVE["native_selection_widget_mode"]:
                self.sprite_calls.append({"op": "wmode", "mode": uc.reg_read(UC_ARM64_REG_W1)})
            elif addr == 0x017D07D8:
                rect = struct.unpack("<4i", uc.mem_read(uc.reg_read(UC_ARM64_REG_X3), 16))
                self.guide_rects.append((uc.reg_read(UC_ARM64_REG_W2), rect))
            elif addr == NATIVE["native_review_layout"]:
                a = list(struct.unpack("<6Q", uc.mem_read(uc.reg_read(UC_ARM64_REG_X0), 48)))
                geo = list(struct.unpack("<8H", uc.mem_read(a[4], 16)))
                self.call_log.append({"fn": "review_layout", "args": a, "geo": geo})
            elif addr == SCRATCH_BASE + 0x5000:
                self.call_log.append({"fn": "indirect_screen", "flag0": bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X5), 8))})
            elif addr == SCRATCH_BASE + 0x5100:
                self.vtable_mode_calls.append((uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_W1)))
            elif addr == SCRATCH_BASE + 0x5200:
                self.call_log.append({"fn": "indirect_refresh"})

        for a in stub_addrs:
            self.mu.hook_add(UC_HOOK_CODE, on_code, begin=a, end=a)

    def call_va(
        self,
        va: int,
        *,
        regs: dict[int, int] | None = None,
        until: int | None = None,
        sp: int = STACK_TOP,
    ) -> int:
        self.mu.reg_write(UC_ARM64_REG_SP, sp)
        self.mu.reg_write(UC_ARM64_REG_LR, STOP_ADDR)
        if regs:
            for r, v in regs.items():
                self.mu.reg_write(r, v)
        stop = until if until is not None else STOP_ADDR
        self.mu.emu_start(va, stop, timeout=2_000_000, count=200_000)
        assert self.mu.reg_read(UC_ARM64_REG_PC) == stop
        return self.mu.reg_read(UC_ARM64_REG_W0)


def test_ap_elf_leaf33_and_custom_look_invariants() -> None:
    live = LIVE_SO.read_bytes()
    exp_ap = SPEC["live_baseline_hashes"]["/usr/lib/appFw.so"]
    assert len(live) == exp_ap["size"]
    assert hashlib.sha256(live).hexdigest() == exp_ap["sha256"]
    assert hashlib.sha256(PATCHED_BYTES).hexdigest() == MANIFEST["output_binary"]["sha256"]
    assert MANIFEST["output_binary"]["size_delta"] == 51288
    assert MANIFEST["output_binary"]["in_place_diff_bytes"] < 1024
    assert len(MANIFEST["hooks"]) == 45

    with ELFFile(BytesIO(PATCHED_BYTES)) as elf:
        assert elf.header["e_phnum"] == 8
        assert elf.header["e_phoff"] == 0x05F58000
        assert elf.header["e_shnum"] == 27
        segs = list(elf.iter_segments())
        assert len(segs) == 8
        load_segs = [segs[i].header for i in range(4)]
        assert all(s["p_type"] == "PT_LOAD" for s in load_segs)
        assert [segs[i].header["p_type"] for i in range(4, 8)] == [
            "PT_DYNAMIC",
            "PT_GNU_EH_FRAME",
            "PT_GNU_STACK",
            "PT_GNU_RELRO",
        ]
        for k, s in enumerate(load_segs):
            assert (s["p_vaddr"] % s["p_align"]) == (s["p_offset"] % s["p_align"])
            if k + 1 < len(load_segs):
                nxt = load_segs[k + 1]
                assert s["p_vaddr"] < nxt["p_vaddr"]
                assert ((s["p_vaddr"] + s["p_memsz"] + 0xFFF) & ~0xFFF) <= (nxt["p_vaddr"] & ~0xFFF)
        assert load_segs[0]["p_vaddr"] == 0x0
        assert load_segs[1]["p_vaddr"] == 0x051A8000
        assert load_segs[2]["p_vaddr"] == 0x051B0000
        assert load_segs[3]["p_vaddr"] == 0x051B7718
        assert load_segs[3]["p_vaddr"] + load_segs[3]["p_memsz"] == 0x098A1CD0

    # Leaf 33 count == 10 + 4 updated relas + 38 custom-look spans byte-for-byte identical
    assert struct.unpack_from("<I", PATCHED_BYTES, 0x05A4EC7C)[0] == 10
    for sp in RE_MAP["custom_look_preservation"]["spans"]:
        s, e = int(sp["off_start"], 16), int(sp["off_end"], 16)
        assert PATCHED_BYTES[s:e] == live[s:e]


def test_state_cold_restore_and_persistence() -> None:
    h = APHarness()
    # Persist id=7 (7:6) into VFS before cold restore
    h.vfs["/setting/custom_aspect_v2.dat"] = struct.pack("<4I", 0x32505243, 2, 7, (~7) & 0xFFFFFFFF)
    got = h.call_va(SYMS["aspect_preview_menu_get"])
    assert got == 7

    # Select custom alias 5636 (21:9 -> id 8) -> translates to native 126 and writes persisted file
    alias = h.call_va(SYMS["aspect_preview_before_apply"], regs={UC_ARM64_REG_W0: 5636})
    assert alias == 126
    assert (h.call_va(SYMS["aspect_ap_completed_selection_read"]) & 15) == 8

    h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: 5637})  # 2.35:1 -> id 9
    assert h.native_commits[-1] == 126
    persisted = struct.unpack("<4I", h.vfs["/setting/custom_aspect_v2.dat"])
    assert persisted == (0x32505243, 2, 9, (~9) & 0xFFFFFFFF)
    assert h.call_va(SYMS["aspect_preview_menu_get"]) == 9
    # menu_set also persists both custom and revert-to-3:2 cleanly
    h.call_va(SYMS["aspect_preview_menu_set"], regs={UC_ARM64_REG_W0: 6})
    assert struct.unpack("<4I", h.vfs["/setting/custom_aspect_v2.dat"]) == (
        0x32505243, 2, 6, (~6) & 0xFFFFFFFF,
    )
    h.call_va(SYMS["aspect_preview_menu_set"], regs={UC_ARM64_REG_W0: 0})
    assert struct.unpack("<4I", h.vfs["/setting/custom_aspect_v2.dat"]) == (
        0x32505243, 2, 0, 0xFFFFFFFF,
    )
    assert h.call_va(SYMS["aspect_preview_before_apply"], regs={UC_ARM64_REG_W0: 5634}) == 126
    assert h.call_va(SYMS["aspect_preview_before_apply"], regs={UC_ARM64_REG_W0: 126}) == 126
    assert struct.unpack("<4I", h.vfs["/setting/custom_aspect_v2.dat"]) == (
        0x32505243, 2, 0, 0xFFFFFFFF,
    )


def test_menu_registration_aslr_sync_gate_and_serializer_hooks() -> None:
    h = APHarness()
    # Hook 01..04 registration + ASLR sync check: alter native_option_table row0 +0x58/+0x98 to simulated ASLR slide
    _w64(h.mu, 0x05993618 + 0x58, 0xDEAD000112233445)
    _w64(h.mu, 0x05993618 + 0x98, 0xBEEF000556677889)

    mgr = SCRATCH_BASE + 0x2000
    h.call_va(HOOKS["01_option_reg"], until=HOOKS["01_option_reg"] + 4, regs={UC_ARM64_REG_X20: mgr})
    assert len(h.reg_calls["opt"]) == 2
    assert len(h.reg_calls["opt"][-1]) == 6 * 16
    for i in range(6):
        alias, res, row_ptr = struct.unpack_from("<IIQ", h.reg_calls["opt"][-1], i * 16)
        assert alias == 5632 + i and row_ptr == 0x051B0000 + (4 + i) * 184
        assert _u32(h.mu, row_ptr + 0x08) == int(SPEC["aspect_ratios"][i]["string_id"], 16)
        assert _u32(h.mu, row_ptr + 0x0C) == int(SPEC["aspect_ratios"][i]["icon_menu_small_id"], 16)
        assert _u32(h.mu, row_ptr + 0x48) == int(SPEC["aspect_ratios"][i]["icon_fn_normal_id"], 16)
        assert _u32(h.mu, row_ptr + 0x4C) == int(SPEC["aspect_ratios"][i]["icon_fn_selected_id"], 16)
        assert _u64(h.mu, row_ptr + 0x58) == 0xDEAD000112233445
        assert _u32(h.mu, row_ptr + 0x60) == 4 + i
        assert _u64(h.mu, row_ptr + 0x98) == 0xBEEF000556677889

    # Verify stock rows (0..3) and custom rows (4..9) +0x60 round-trip via real appFw.so extractor 0x01b6eae0
    rows_buf = SCRATCH_BASE + 0x3000
    for k in range(4):
        stock_row = bytes(h.mu.mem_read(0x05993618 + k * 184, 184))
        h.mu.mem_write(rows_buf + k * 184, stock_row)
    h.mu.mem_write(rows_buf + 4 * 184, bytes(h.mu.mem_read(0x051B0000 + 4 * 184, 6 * 184)))
    _w32(h.mu, mgr + 0x54, 10)
    _w64(h.mu, mgr + 0x58, rows_buf)
    for k in range(10):
        row_alias = _u32(h.mu, rows_buf + k * 184 + 0x04)
        got_val = h.call_va(
            0x01B6EAE0,
            until=0x01B6EB14,
            regs={UC_ARM64_REG_X3: mgr, UC_ARM64_REG_X21: row_alias},
        )
        assert got_val == k, f"alias={row_alias} expected value={k}, got {got_val}"
    assert h.call_va(0x01B6EAE0, until=0x01B6EB14, regs={UC_ARM64_REG_X3: mgr, UC_ARM64_REG_X21: 9999}) == 0xFFFFFFFF

    h.call_va(HOOKS["02_parent_reg"], until=HOOKS["02_parent_reg"] + 4, regs={UC_ARM64_REG_X20: mgr})
    h.call_va(HOOKS["03_alias_fwd_reg"], until=HOOKS["03_alias_fwd_reg"] + 4, regs={UC_ARM64_REG_X19: mgr})
    h.call_va(HOOKS["04_alias_rev_reg"], until=HOOKS["04_alias_rev_reg"] + 4, regs={UC_ARM64_REG_X19: mgr})
    h.call_va(HOOKS["36_alias_pri_fwd_reg"], until=HOOKS["36_alias_pri_fwd_reg"] + 4, regs={UC_ARM64_REG_X19: mgr})
    h.call_va(HOOKS["37_alias_pri_rev_reg"], until=HOOKS["37_alias_pri_rev_reg"] + 4, regs={UC_ARM64_REG_X19: mgr})
    assert struct.unpack("<12I", h.reg_calls["parent"][-1]) == tuple(x for i in range(6) for x in (5632 + i, 33))
    assert struct.unpack("<12I", h.reg_calls["fwd"][-1]) == tuple(x for i in range(6) for x in (5632 + i, 5632 + i))
    assert struct.unpack("<12I", h.reg_calls["rev"][-1]) == tuple(x for i in range(6) for x in (5632 + i, 5632 + i))
    assert struct.unpack("<12I", h.reg_calls["pri_fwd"][-1]) == tuple(x for i in range(6) for x in (5632 + i, 5632 + i))
    assert struct.unpack("<12I", h.reg_calls["pri_rev"][-1]) == tuple(x for i in range(6) for x in (5632 + i, 5632 + i))

    # Hook 05: option gate allows 5632..5637 -> 1, forwards others
    assert h.call_va(HOOKS["05_option_gate"], regs={UC_ARM64_REG_W0: 5634}) == 1
    assert h.call_va(HOOKS["05_option_gate"], regs={UC_ARM64_REG_W0: 126}) == 0x77

    # Hook 07: size alias maps 5632..5637 -> 126 before sub #126 (+100 stub)
    assert h.call_va(HOOKS["07_size_alias"], regs={UC_ARM64_REG_W0: 5635}) == 100
    assert h.call_va(HOOKS["07_size_alias"], regs={UC_ARM64_REG_W0: 128}) == 102

    # Hook 09: native domain clamps 4..9 -> 0 while preserving NZCV
    prm = SCRATCH_BASE + 0x2200
    _w32(h.mu, prm, 7)
    h.mu.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    h.call_va(HOOKS["09_native_domain"], regs={UC_ARM64_REG_X0: prm})
    assert _u32(h.mu, prm) == 0
    assert (h.mu.reg_read(UC_ARM64_REG_NZCV) & 0xF0000000) == 0xA0000000

    # Hook 10 snapshots the private ID while preserving the native enum and frame.
    h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: 5633})
    fp = STACK_TOP - 0x200
    x19 = SCRATCH_BASE + 0x2400
    _w32(h.mu, x19 + 8, 0)  # native 3:2 in request
    _w32(h.mu, fp + 0x60, 0xCAFEBABE)  # must NOT be clobbered!
    h.call_va(HOOKS["10_serializer_hook"], until=HOOKS["10_serializer_hook"] + 4, regs={UC_ARM64_REG_FP: fp, UC_ARM64_REG_X19: x19})
    assert h.mu.reg_read(UC_ARM64_REG_W1) == 0
    assert _u32(h.mu, fp + 0x74) == 5
    assert _u32(h.mu, fp + 0x60) == 0xCAFEBABE


@pytest.mark.parametrize(
    ("native_aspect", "alias", "wire"),
    [(0, ratio["alias"], ratio["wire"]) for ratio in SPEC["aspect_ratios"]]
    + [(0, 126, 2), (1, 5634, 1), (2, 5634, 0), (3, 5634, 3)],
)
def test_still_format_command_trace_matches_packet(
    native_aspect: int, alias: int, wire: int,
) -> None:
    """Execute the native serializer and its trace prologue up to the two sinks."""
    h = APHarness()
    for page in (0x03682000, 0x04C7D000):
        h.mu.mem_map(page, 0x1000, UC_PROT_ALL)
        h.mu.mem_write(page, PATCHED_BYTES[page:page + 0x1000])

    recorded = []
    sent = []

    def copy_trace(uc, address, size, user_data):
        assert uc.reg_read(UC_ARM64_REG_W0) == 0x2A
        assert uc.reg_read(UC_ARM64_REG_W1) == 0x402D
        data = uc.reg_read(UC_ARM64_REG_X2)
        length = uc.reg_read(UC_ARM64_REG_X3)
        assert length == 0x10
        recorded.append(bytes(uc.mem_read(data, length)))

    def send_packet(uc, address, size, user_data):
        assert uc.reg_read(UC_ARM64_REG_W3) == 0x402D
        data = uc.reg_read(UC_ARM64_REG_X1)
        length = uc.reg_read(UC_ARM64_REG_X2)
        assert length == 0x18
        sent.append(bytes(uc.mem_read(data, length)))
        _w32(uc, uc.reg_read(UC_ARM64_REG_X4) + 8, 0xF000)

    def memset(uc, address, size, user_data):
        dst = uc.reg_read(UC_ARM64_REG_X0)
        byte = uc.reg_read(UC_ARM64_REG_W1) & 0xFF
        count = uc.reg_read(UC_ARM64_REG_X2)
        uc.mem_write(dst, bytes([byte]) * count)

    for address in (0x03529858, NATIVE_STILL_FORMAT_SEND, 0x03682538, 0x0165D270):
        _w32(h.mu, address, 0xD65F03C0)
    for address, callback in (
        (0x03682538, copy_trace), (NATIVE_STILL_FORMAT_SEND, send_packet),
        (0x0165D270, memset),
    ):
        h.mu.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: alias})
    request = SCRATCH_BASE + 0x2500
    reply = SCRATCH_BASE + 0x2700
    _w32(h.mu, request + 4, 1)
    _w32(h.mu, request + 8, native_aspect)
    h.call_va(0x03547244, regs={UC_ARM64_REG_X0: request, UC_ARM64_REG_X1: reply})
    assert _u32(h.mu, reply) == 0
    assert len(sent) == len(recorded) == 1
    assert sent[0][8] == wire
    assert recorded[0] == sent[0][8:]


@pytest.mark.parametrize(("hook", "count"), [
    ("12_preview_bind_first", 565),
    ("13_preview_bind_second", 383),
    ("14_preview_rot_first", 565),
    ("15_preview_rot_second", 383),
    ("23_sel_create", 98),
    ("24_sel_create_rot", 98),
    ("26_fn38_create", 38),
    ("27_fn38_create_rot", 38),
    ("29_fn76_create", 76),
    ("30_fn76_create_rot", 76),
])
@pytest.mark.parametrize("null_flags", [False, True])
def test_screen_create_rejects_unusable_flags(hook: str, count: int, null_flags: bool) -> None:
    h = APHarness()
    native_create = SCRATCH_BASE + 0x7000
    _w32(h.mu, native_create, 0xD65F03C0)
    calls = []

    def record_create(uc, address, size, user_data):
        calls.append((uc.reg_read(UC_ARM64_REG_SP), uc.reg_read(UC_ARM64_REG_NZCV)))

    h.mu.hook_add(UC_HOOK_CODE, record_create, begin=native_create, end=native_create)
    va = HOOKS[hook]
    h.call_va(va, until=va + 4, regs={
        UC_ARM64_REG_X0: SCRATCH_BASE + 0x7100,
        UC_ARM64_REG_X2: SCRATCH_BASE + 0x7200,
        UC_ARM64_REG_W3: count if null_flags else 1,
        UC_ARM64_REG_X5: 0 if null_flags else 1,
        UC_ARM64_REG_X8: native_create,
        UC_ARM64_REG_NZCV: 0xA0000000,
    })
    assert calls == [(STACK_TOP, 0xA0000000)]


def test_preview_guides_capability_capacity_and_draw() -> None:
    h = APHarness()
    h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: 5632})  # id 4 (17:6)

    # Set up presenter with valid table + guide param + widget + model
    presenter = SCRATCH_BASE + 0x10000
    table = SCRATCH_BASE + 0x18000
    widget = SCRATCH_BASE + 0x19000
    param = widget + 0x1D8
    _w64(h.mu, presenter + 0x258, table)
    _w32(h.mu, table + 4 * 16, 0x3D)
    _w64(h.mu, table + 4 * 16 + 8, param)
    _w32(h.mu, presenter + 0x1640 + 0x22C8, 2)
    _w32(h.mu, presenter + 0x1640 + 0x22A0, 0)

    # Build 565-row layout descriptor array with small valid types (type 0x00=7u, row4=0x3d=54u)
    view = SCRATCH_BASE + 0x28000
    layout = SCRATCH_BASE + 0x30000
    flags = SCRATCH_BASE + 0x40000
    _w64(h.mu, presenter + 0x250, view)
    _w64(h.mu, view + 0x3EC8 + 4 * 8, widget)
    _w32(h.mu, view + 0x3EA0, 565 * 7 * 128 + 54 * 128 + 4096)  # plenty of capacity
    h.mu.mem_write(layout, b"\x00" * (565 * 52))
    h.mu.mem_write(flags, b"\x00" * 565)
    _w32(h.mu, layout + 4 * 52, 0x3D)
    h.mu.mem_write(flags + 4, b"\x01")  # originally disabled

    # Hook 12: bind_first reads real layer from [x19, #0x260] (NOT w21), clears flag[4] for BLR x8,
    # then restores flag[4]=1 & registers slot 0.
    _w32(h.mu, presenter + 0x260, 0)
    h.call_va(
        HOOKS["12_preview_bind_first"],
        until=HOOKS["12_preview_bind_first"] + 4,
        regs={
            UC_ARM64_REG_X0: view,
            UC_ARM64_REG_X2: layout,
            UC_ARM64_REG_W3: 565,
            UC_ARM64_REG_X5: flags,
            UC_ARM64_REG_X8: SCRATCH_BASE + 0x5000,
            UC_ARM64_REG_X19: presenter,
            UC_ARM64_REG_X21: 0x55,  # deliberate non-zero w21 to prove [x19, #0x260]=0 is used
        },
    )
    assert h.call_log[-1]["flag0"][4] == 0  # enabled inside create_screen BLR x8!
    assert h.mu.mem_read(flags + 4, 1)[0] == 1  # restored afterward

    # Creating another non-guide layer (w21=0, [x19, #0x260]=1, no 0x3D) must NOT overwrite slot 0!
    other_table = SCRATCH_BASE + 0x1A000
    other_layout = SCRATCH_BASE + 0x3A000
    _w64(h.mu, presenter + 0x258, other_table)
    _w32(h.mu, presenter + 0x260, 1)
    h.mu.mem_write(other_layout, b"\x00" * (16 * 52))
    h.call_va(
        HOOKS["12_preview_bind_first"],
        until=HOOKS["12_preview_bind_first"] + 4,
        regs={
            UC_ARM64_REG_X0: view,
            UC_ARM64_REG_X2: other_layout,
            UC_ARM64_REG_W3: 16,
            UC_ARM64_REG_X5: flags,
            UC_ARM64_REG_X8: SCRATCH_BASE + 0x5000,
            UC_ARM64_REG_X19: presenter,
            UC_ARM64_REG_X21: 0,
        },
    )
    _w64(h.mu, presenter + 0x258, table)
    _w32(h.mu, presenter + 0x260, 0)

    # Hook 18 & 19: master capability override on row 4 (fam 0) & row 3 (fam 1), native fallback on other rows or stock 3:2
    assert h.call_va(HOOKS["18_preview_cap_first"], regs={UC_ARM64_REG_X0: presenter, UC_ARM64_REG_W1: 4}) == 1
    assert h.call_va(HOOKS["18_preview_cap_first"], regs={UC_ARM64_REG_X0: presenter, UC_ARM64_REG_W1: 2}) == 0
    _w32(h.mu, presenter + 0x14D8 + 0x22C8, 2)
    _w32(h.mu, presenter + 0x14D8 + 0x22A0, 0)
    assert h.call_va(HOOKS["19_preview_cap_second"], regs={UC_ARM64_REG_X0: presenter, UC_ARM64_REG_W1: 3}) == 1
    assert h.call_va(HOOKS["19_preview_cap_second"], regs={UC_ARM64_REG_X0: presenter, UC_ARM64_REG_W1: 2}) == 0
    # Switch back to stock 3:2 -> both master capability gates fall back and return 0 even with Grid/Marker OFF
    h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: 126})
    assert h.call_va(HOOKS["18_preview_cap_first"], regs={UC_ARM64_REG_X0: presenter, UC_ARM64_REG_W1: 4}) == 0
    assert h.call_va(HOOKS["19_preview_cap_second"], regs={UC_ARM64_REG_X0: presenter, UC_ARM64_REG_W1: 3}) == 0
    h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: 5632})  # restore id 4 (17:6)

    # Hook 16: producer_wrapper -> still_display_gate -> guide_update
    model = presenter + 0x1640
    _w32(h.mu, param + 0x40, 1)
    h.call_va(
        HOOKS["16_preview_prod_first"],
        until=HOOKS["16_preview_prod_first"] + 4,
        regs={UC_ARM64_REG_X1: param, UC_ARM64_REG_X3: model},
    )
    assert any(c.get("fn") == hex(NATIVE["native_guide_producer_body"]) for c in h.call_log)

    # Configure widget active fields & run Hook 21 (guide_update) -> calls native_guide_fit with d0 = 17/6
    _w64(h.mu, widget, SCRATCH_BASE + 0x5100)  # fake vtable ptr (entry +0x30 -> ret stub)
    _w64(h.mu, SCRATCH_BASE + 0x5100 + 0x30, SCRATCH_BASE + 0x5100)  # vtable is self! Wait: [x2] -> load [x2, #0x30] -> store at widget+0x48 or distinct table!
    vtab = SCRATCH_BASE + 0x6000
    _w64(h.mu, widget, vtab)
    _w64(h.mu, vtab + 0x30, SCRATCH_BASE + 0x5100)
    h.mu.mem_write(widget + 0x204, b"\x01")
    h.mu.mem_write(widget + 0x21C, b"\x01")
    h.mu.mem_write(widget + 0x21D, b"\x00")
    _w32(h.mu, widget + 0x208, 0)
    _w32(h.mu, widget + 0x20C, 0)
    _w32(h.mu, widget + 0x210, 640)
    _w32(h.mu, widget + 0x214, 480)
    _w32(h.mu, widget + 0x218, 1)  # source aspect index
    _w32(h.mu, widget + 0x224, 3)

    h.call_log.clear()
    h.call_va(HOOKS["21_preview_guide_update"], regs={UC_ARM64_REG_X0: widget})
    fit_call = next(c for c in h.call_log if c["fn"] == hex(NATIVE["native_guide_fit"]))
    assert abs(fit_call["d0"] - (17.0 / 6.0)) < 1e-12
    assert _u32(h.mu, widget + 0x224) == 3  # restored!

    # Hook 22: guide destructor unbinds slot cleanly
    h.call_va(HOOKS["22_preview_guide_dtor"], regs={UC_ARM64_REG_X0: widget})
    assert any(c.get("fn") == "guide_dtor_native" for c in h.call_log)


@pytest.mark.parametrize("family", [0, 1])
def test_shooting_guide_survives_native_marker_suppression(family: int) -> None:
    h = APHarness(real_guide_producer=True)
    presenter, model, view = (SCRATCH_BASE + offset for offset in (0x10000, 0x20000, 0x30000))
    table, widget, layout, flags = (SCRATCH_BASE + offset for offset in (0x40000, 0x50000, 0x60000, 0x70000))
    row, rows, view_off, table_off, bind_hook, producer_hook = (
        (4, 565, 0x250, 0x258, "12_preview_bind_first", "16_preview_prod_first") if family == 0
        else (3, 383, 0x198, 0x1A0, "13_preview_bind_second", "17_preview_prod_second")
    )
    param = widget + 0x1D8
    _w64(h.mu, presenter + view_off, view)
    _w64(h.mu, presenter + table_off, table)
    _w64(h.mu, view + 0x3EC8 + row * 8, widget)
    _w32(h.mu, view + 0x3EA0, 0x400000)
    _w32(h.mu, table + row * 16, 0x3D)
    _w64(h.mu, table + row * 16 + 8, param)
    _w32(h.mu, layout + row * 52, 0x3D)
    h.call_va(HOOKS[bind_hook], until=HOOKS[bind_hook] + 4, regs={
        UC_ARM64_REG_X0: view, UC_ARM64_REG_X2: layout, UC_ARM64_REG_W3: rows,
        UC_ARM64_REG_X5: flags, UC_ARM64_REG_X8: SCRATCH_BASE + 0x5000, UC_ARM64_REG_X19: presenter,
    })

    _w32(h.mu, model + 0x22C8, 2)
    _w32(h.mu, model + 0x22F0, 8)
    _w32(h.mu, model + 0x2310, 24)
    _w32(h.mu, model + 0x2330, 624)
    _w32(h.mu, model + 0x2350, 428)
    h.mu.mem_write(model + 0x2458, b"\x01")
    vtable = SCRATCH_BASE + 0x6000
    _w64(h.mu, widget, vtable)
    _w64(h.mu, vtable + 0x30, SCRATCH_BASE + 0x5100)
    h.mu.mem_write(widget + 0x204, b"\x01")

    def produce() -> None:
        h.call_va(HOOKS[producer_hook], until=HOOKS[producer_hook] + 4, regs={
            UC_ARM64_REG_X1: param, UC_ARM64_REG_X3: model,
        })

    for i, t in enumerate((101, 95, 52, 69, 76, 77)):
        alias = 5632 + i
        h.call_va(SYMS["aspect_preview_before_apply"], regs={UC_ARM64_REG_W0: alias})
        produce()
        # Confirming the already applied Fn option may precede the next producer pass.
        h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: alias})
        assert h.mu.mem_read(widget + 0x21C, 1) == b"\x01"
        assert struct.unpack("<4I", h.mu.mem_read(widget + 0x208, 16)) == (8, 24, 624, 428)
        h.guide_rects.clear()
        h.call_va(HOOKS["21_preview_guide_update"], regs={UC_ARM64_REG_X0: widget})
        assert h.vtable_mode_calls[-1] == (widget, 2)
        filled = [r for visible, r in h.guide_rects if visible and min(r[2:]) > 2]
        if i in (2, 3):
            assert filled == [(8, 24, t, 428), (632 - t, 24, t, 428)]
        else:
            assert filled == [(8, 24, 624, t), (8, 452 - t, 624, t)]

    # Retain the native early suppression when that model mode is active.
    _w32(h.mu, model + 0x2390, 1)
    produce()
    assert h.mu.mem_read(widget + 0x21C, 1) == b"\x00"
    _w32(h.mu, model + 0x2390, 0)

    # The same registered widget must revert to the stock producer for 3:2.
    h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: 126})
    produce()
    assert h.mu.mem_read(widget + 0x21C, 1) == b"\x00"


def test_selection_fn38_fn76_bar_geometry_and_draw() -> None:
    h = APHarness()
    p = SCRATCH_BASE + 0x50000
    view = SCRATCH_BASE + 0x60000
    table = SCRATCH_BASE + 0x68000
    widget = SCRATCH_BASE + 0x69000
    param = widget + 0x1D8
    sprite = widget + 0x248
    model = p + 0xE68

    # Leaf 33 selection screen (p+0x54F0=33, p+0x6E40=5636 = 21:9) draws 2 opaque bars + 7 zero rects
    _w32(h.mu, p + 0x54F0, 33)
    _w32(h.mu, p + 0x6E40, 5636)
    _w32(h.mu, p + 8, 0)  # landscape
    _w64(h.mu, p + 0x80, view)
    _w64(h.mu, p + 0x88, table)
    _w32(h.mu, view + 0x3E90, 98)
    _w64(h.mu, view + 0x3EC8 + 4 * 8, widget)
    _w32(h.mu, table + 0, 0x3A)
    _w64(h.mu, table + 8, SCRATCH_BASE + 0x6A000)  # grid
    _w32(h.mu, table + 64, 0)
    _w64(h.mu, table + 72, param)
    _w32(h.mu, param + 0x20, 640)
    _w32(h.mu, param + 0x24, 480)
    _w64(h.mu, sprite + 0xD0, SCRATCH_BASE + 0x6B000)
    _w32(h.mu, sprite + 0xD8, 0x00090009)
    _w64(h.mu, sprite + 0x78, 0)
    _w32(h.mu, sprite + 0x80, 0xFFFFFFFF)

    _w32(h.mu, model + 0x1E8, 0)  # 4:3/1:1 native YUV -> 640x480
    _w32(h.mu, model + 0x128, 0)
    _w32(h.mu, model + 0x148, 0)
    _w32(h.mu, model + 0x168, 640)
    _w32(h.mu, model + 0x188, 480)
    _w32(h.mu, model + 0x38E0, 0)
    _w32(h.mu, model + 0x2840, 0)

    # Hook 25: selection_refresh executes BLR x2 + draws 2 opaque bars + 7 zero rects (21:9 top/bottom bars)
    h.call_va(
        HOOKS["25_sel_refresh"],
        until=HOOKS["25_sel_refresh"] + 4,
        regs={UC_ARM64_REG_X19: p, UC_ARM64_REG_X2: SCRATCH_BASE + 0x5200},
    )
    sizes = [c for c in h.sprite_calls if c["op"] == "size"]
    assert len(sizes) == 9
    assert sizes[0]["w"] == 640.0 and sizes[0]["h"] == 86.0
    assert sizes[1]["w"] == 640.0 and sizes[1]["h"] == sizes[0]["h"]
    assert all(s["w"] == 0.0 and s["h"] == 0.0 for s in sizes[2:])

    # Also verify non-Leaf-33 page (e.g. page=0x102) stays untouched without custom bars
    h.sprite_calls.clear()
    _w32(h.mu, p + 0x54F0, 0x102)
    _w32(h.mu, p + 0x6E40, 0x349)
    h.call_va(
        HOOKS["25_sel_refresh"],
        until=HOOKS["25_sel_refresh"] + 4,
        regs={UC_ARM64_REG_X19: p, UC_ARM64_REG_X2: SCRATCH_BASE + 0x5200},
    )
    assert [c for c in h.sprite_calls if c["op"] == "size"] == []

    # Exercise each Fn refresh through option apply and menu commit, then
    # validate all six masks in landscape and both rotated mappings.
    for fn38, hook_id, cnt, dir_off, route_off in [
        (True, "28_fn38_refresh", 38, 0x11F0, 0x0E28),
        (False, "31_fn76_refresh", 76, 0x1248, 0x0F68),
    ]:
        fp_p = SCRATCH_BASE + 0x70000
        _w32(h.mu, fp_p + 8, 0)
        _w32(h.mu, fp_p + dir_off, 0)
        _w32(h.mu, fp_p + route_off, 0)
        _w64(h.mu, fp_p + (0x40 if fn38 else 0x68), view)
        _w64(h.mu, fp_p + (0x48 if fn38 else 0x70), table)
        _w32(h.mu, view + 0x3E90, cnt)
        _w64(h.mu, view + 0x3EC8 + 6 * 8, widget)
        if fn38:
            _w32(h.mu, table + 0, 1)
            _w32(h.mu, table + 48, 0x6A)
            _w32(h.mu, table + 64, 0x6B)
        else:
            _w32(h.mu, table + 0, 0x6A)
            _w32(h.mu, table + 16, 0x6B)
        _w32(h.mu, table + 96, 0)
        _w64(h.mu, table + 104, param)

        def draw_fn() -> list[tuple[float, float, float, float]]:
            h.sprite_calls.clear()
            h.call_va(HOOKS[hook_id], until=HOOKS[hook_id] + 4,
                      regs={UC_ARM64_REG_X19: fp_p, UC_ARM64_REG_X2: SCRATCH_BASE + 0x5200})
            positions = [(c["x"], c["y"]) for c in h.sprite_calls if c["op"] == "pos"]
            sizes = [(c["w"], c["h"]) for c in h.sprite_calls if c["op"] == "size"]
            assert len(positions) == len(sizes) == 9
            assert sizes[2:] == [(0, 0)] * 7
            return [p + s for p, s in zip(positions[:2], sizes[:2], strict=True)]

        for direction, mapping, route in [(0, 0, 0), (1, 0, 1), (1, 4, 1), (2, 0, 0), (2, 4, 0)]:
            h.model_vals.update(orientation=direction, mapping=mapping, output=route)
            h.sync_model_getters()
            _w32(h.mu, fp_p + 8, direction)
            _w32(h.mu, fp_p + dir_off, direction)
            _w32(h.mu, fp_p + route_off, route)
            _w32(h.mu, param + 0x20, 480 if direction else 640)
            _w32(h.mu, param + 0x24, 640 if direction else 480)
            for i, thickness in enumerate((113, 107, 53, 71, 86, 87)):
                alias = 5632 + i
                h.call_va(HOOKS["08_option_apply"], regs={UC_ARM64_REG_X0: fp_p, UC_ARM64_REG_W1: alias})
                assert h.call_va(SYMS["aspect_ap_completed_selection_read"]) & 15 == i + 4
                h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: alias})
                assert h.call_va(SYMS["aspect_ap_completed_selection_read"]) & 15 == i + 4
                t = thickness
                if i in (2, 3):
                    bars = [(0, 0, t, 480), (640 - t, 0, t, 480)]
                else:
                    bars = [(0, 0, 640, t), (0, 480 - t, 640, t)]
                if direction and (direction == 1) != (mapping == 4):
                    bars = [(480 - y - hh, x, hh, w) for x, y, w, hh in bars]
                elif direction:
                    bars = [(y, 640 - x - w, hh, w) for x, y, w, hh in bars]
                assert draw_fn() == bars

            h.call_va(SYMS["aspect_preview_menu_commit"], regs={UC_ARM64_REG_W0: 126})
            assert [(w, hh) for _, _, w, hh in draw_fn()] == [(0, 0), (0, 0)]


def test_fit_autoreview_and_still_size_all_18_pairs() -> None:
    h = APHarness()
    # 1. Hook 32..34: AutoReview layout fit across A7C II row 4/5 & device 1/2/4 offsets (0x04/0x12/0x20)
    args = SCRATCH_BASE + 0x80000
    result = SCRATCH_BASE + 0x81000
    seq = SCRATCH_BASE + 0x82000
    geo_tbl = SCRATCH_BASE + 0x83000
    ch_tbl = SCRATCH_BASE + 0x84000

    pin = seq + 0x13C
    h.mu.mem_write(pin + 0x1E, b"\x01")
    h.mu.mem_write(pin + 0x36, struct.pack("<2H", 7008, 3000))  # 21:9

    for dev, sel_off in [(1, 0x5C), (2, 0x6A), (4, 0x78)]:
        h.call_log.clear()
        h.mu.mem_write(args, struct.pack("<IIIIIIIIQQ", 2, 0, 7, dev, 0, 0, 0, 0, geo_tbl, ch_tbl))
        h.mu.mem_write(ch_tbl, b"\x00" * 0x140)
        h.mu.mem_write(ch_tbl + sel_off, bytes([25]))
        h.mu.mem_write(geo_tbl + 25 * 12, struct.pack("<2H", 0, 0) + b"\x01\x00\x00\x00" + struct.pack("<4H", 0, 26, 640, 428))

        h.call_va(
            HOOKS["32_review_layout_1"],
            until=HOOKS["32_review_layout_1"] + 4,
            regs={UC_ARM64_REG_X0: args, UC_ARM64_REG_X1: result, UC_ARM64_REG_X19: seq},
        )
        rec = next(c for c in h.call_log if c.get("fn") == "review_layout")
        assert rec["geo"][2] == 0
        assert rec["geo"][4] == 0 and rec["geo"][6] == 640
        assert 260 <= rec["geo"][7] <= 280 and rec["geo"][7] % 2 == 0
        assert rec["geo"][5] == 26 + (428 - rec["geo"][7]) // 2

    # 2. Hook 35: still_size accepts all 18 custom pairs in both orientations for STILL,
    # and forwards unknown dims, non-STILL ([x0]!=0), or null x0 to native
    obj = SCRATCH_BASE + 0x85000
    _w32(h.mu, obj, 0)
    for ratio in SPEC["aspect_ratios"]:
        for w, hh in ratio["sizes_ff_apsc"]:
            for width, height in ((w, hh), (hh, w)):
                _w32(h.mu, obj + 0xB84, width)
                _w32(h.mu, obj + 0xB88, height)
                assert h.call_va(HOOKS["35_still_size"], regs={UC_ARM64_REG_X0: obj}) == 1
    _w32(h.mu, obj + 0xB84, 7008)
    _w32(h.mu, obj + 0xB88, 4672)
    assert h.call_va(HOOKS["35_still_size"], regs={UC_ARM64_REG_X0: obj}) == 99
    _w32(h.mu, obj, 1)
    _w32(h.mu, obj + 0xB84, 7008)
    _w32(h.mu, obj + 0xB88, 2984)
    assert h.call_va(HOOKS["35_still_size"], regs={UC_ARM64_REG_X0: obj}) == 99
    assert h.call_va(HOOKS["35_still_size"], regs={UC_ARM64_REG_X0: 0}) == 99


@pytest.mark.parametrize("model_backing", [False, True])
def test_native_0512_setter_notifies_even_when_native_value_is_equal(model_backing: bool) -> None:
    """Execute the stock setter and integer dispatch with independent trace/notify probes."""
    h = APHarness()
    setter = NATIVE["native_aspect_set"]
    h.mu.mem_write(setter, PATCHED_BYTES[setter:setter + 4])
    for page in (0x0367F000, 0x03681000, 0x03682000, 0x03683000, 0x05030000,
                 0x05B7F000, 0x05B4B000, 0x07E6C000):
        h.mu.mem_map(page, 0x1000, UC_PROT_ALL)
        if page in (0x03681000, 0x03683000, 0x05030000):
            h.mu.mem_write(page, PATCHED_BYTES[page:page + 0x1000])

    # Original dynamic relocations for the property type array and its integer writer.
    _w64(h.mu, 0x05B7FA90, 0x0502BA98)
    _w64(h.mu, 0x05B4BB08, 0x03681C00)
    backing = SCRATCH_BASE + 0xA4000
    _w64(h.mu, 0x07E6CBC0, backing if model_backing else 0)

    notifications = []
    records = []

    def inspect_call(uc, address, size, user_data):
        if address == 0x0367FB40:
            data = uc.reg_read(UC_ARM64_REG_X1)
            records.append(struct.unpack("<BBHII", uc.mem_read(data, 12))[2:])
        else:
            notifications.append((address, uc.reg_read(UC_ARM64_REG_W0)))
        uc.reg_write(UC_ARM64_REG_W0, 0)

    for address in (0x03682CE4, 0x03681670):
        h.mu.mem_write(address, struct.pack("<II", 0x52800000, 0xD65F03C0))
    for address in (0x0367FB40, 0x02506FF0, 0x02506218):
        _w32(h.mu, address, 0xD65F03C0)
        h.mu.hook_add(UC_HOOK_CODE, inspect_call, begin=address, end=address)

    for option in (6, 7, 0):
        h.call_va(SYMS["aspect_preview_menu_set"], regs={UC_ARM64_REG_W0: option})
        assert h.call_va(SYMS["aspect_preview_menu_get"]) == option
    expected = [(0x02506FF0, 0x0512), (0x02506218, 0x0512)]
    assert notifications == expected * 3
    assert records == []

    h.call_va(SYMS["aspect_preview_menu_set"], regs={UC_ARM64_REG_W0: 2})
    assert _u32(h.mu, h.getter_addrs["still_aspect"]) == 2
    assert _u32(h.mu, backing) == (2 if model_backing else 0)
    assert notifications[-2:] == expected
    assert records == [(0x0512, 0, 2)]


def test_fit_autoreview_real_0x034f132c_and_live_tables() -> None:
    """End-to-end Unicorn emulation of Hook 33 -> aspect_review_layout -> real 0x034c5f18 -> 0x034f132c
    using live geometry_table (0x04c65150) & sel_tbl_A/B/C with 0xAA stack sentinels."""
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, 0x300000)

    mu.mem_map(0x01650000, 0x01F10000, UC_PROT_ALL)
    mu.mem_write(0x01650000, PATCHED_BYTES[0x01650000:0x03560000])
    mu.mem_map(0x04C65000, 0x00003000, UC_PROT_ALL)
    mu.mem_write(0x04C65000, PATCHED_BYTES[0x04C65000:0x04C68000])
    mu.mem_map(0x051A8000, 0x0000C000, UC_PROT_ALL)
    mu.mem_write(0x051A8000, PATCHED_BYTES[0x05F58000:0x05F60000])
    mu.mem_write(0x051B0000, PATCHED_BYTES[0x05F60000:0x05F61000])
    mu.mem_map(0x03683000, 0x1000, UC_PROT_ALL)
    mu.mem_map(0x0910F000, 0x1000, UC_PROT_ALL)
    mu.mem_map(SCRATCH_BASE, 0x00020000, UC_PROT_ALL)
    mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)

    ret_insn = struct.pack("<I", 0xD65F03C0)
    mu.mem_write(STOP_ADDR, ret_insn)
    for stub in (0x03683324, 0x036833E4, 0x01794224, 0x01794280, 0x034E552C, 0x034E349C):
        mu.mem_write(stub, ret_insn)

    ipc_msgs: list[tuple[int, bytes]] = []

    def on_ipc(uc: Uc, addr: int, size: int, ud: object) -> None:
        if addr == 0x034E552C:
            cmd = uc.reg_read(UC_ARM64_REG_W0)
            msg = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X1), 0x28))
            ipc_msgs.append((cmd, msg))
            _w32(uc, uc.reg_read(UC_ARM64_REG_X3) + 8, 0)
            uc.reg_write(UC_ARM64_REG_W0, 0)
        elif addr == 0x034E349C:
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, on_ipc, begin=0x034E552C, end=0x034E552C)
    mu.hook_add(UC_HOOK_CODE, on_ipc, begin=0x034E349C, end=0x034E349C)

    def run_case(sel_tbl_va: int, device: int, row_mode: int, w: int, h: int) -> tuple[int, tuple[int, int, int, int]]:
        ipc_msgs.clear()
        args = SCRATCH_BASE + 0x1000
        result = SCRATCH_BASE + 0x1100
        seq = SCRATCH_BASE + 0x2000
        mu.mem_write(STACK_TOP - 0x400, b"\xAA" * 0x400)
        mu.mem_write(args, struct.pack("<IIIIIIIIQQ", 2, 0, 7, device, row_mode, 0, 0, 0, 0x04C65150, sel_tbl_va))
        _w32(mu, result, 0)
        mu.mem_write(seq + 0x13C + 0x1E, b"\x01")
        mu.mem_write(seq + 0x13C + 0x36, struct.pack("<2H", w, h))

        mu.reg_write(UC_ARM64_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM64_REG_LR, STOP_ADDR)
        mu.reg_write(UC_ARM64_REG_X0, args)
        mu.reg_write(UC_ARM64_REG_X1, result)
        mu.reg_write(UC_ARM64_REG_X19, seq)
        mu.emu_start(HOOKS["33_review_layout_2"], HOOKS["33_review_layout_2"] + 4, timeout=2_000_000, count=200_000)
        assert len(ipc_msgs) == 1
        cmd, msg = ipc_msgs[0]
        assert cmd == 0x92840747
        assert msg[8] == device
        mode_flag = msg[9]
        box = struct.unpack_from("<4H", msg, 0x14)
        return mode_flag, box

    # 17:6 (1616x570) on sel_tbl_B (0x04c65f28) device=2 (0x6a: box 640x428@(0,26)) -> explicit letterbox (0,127,640,226)
    assert run_case(0x04C65F28, 2, 0, 1616, 570) == (0, (0, 127, 640, 226))
    # 5:4 (5840x4672) on sel_tbl_B (0x04c65f28) device=2 (0x6a: box 640x428@(0,26)) -> explicit pillarbox (54,26,532,428)
    assert run_case(0x04C65F28, 2, 0, 5840, 4672) == (0, (54, 26, 532, 428))
    # 5:4 (5840x4672) on sel_tbl_B (0x04c65f28) device=1 (0x5c: box 640x428@(0,0)) -> explicit pillarbox (54,0,532,428)
    assert run_case(0x04C65F28, 1, 0, 5840, 4672) == (0, (54, 0, 532, 428))
    # 17:6 on LCD (0x04c65d68) device=1 (0x5c: box 640x480@(0,0)) & device=4 HDMI (0x78: 540x480@(50,0), envelope 640x480)
    assert run_case(0x04C65D68, 1, 0, 1616, 570) == (0, (0, 113, 640, 254))
    assert run_case(0x04C65D68, 4, 0, 1920, 680) == (0, (0, 89, 640, 302))
    assert run_case(0x04C65D68, 4, 0, 5840, 4672) == (0, (94, 0, 452, 480))
    # sel_tbl_C (0x04c662a8) device=2 has idx=0 (disabled display 0x0@(0,0), mode=1) -> clean native fallback without crash
    assert run_case(0x04C662A8, 2, 0, 1616, 570) == (1, (0, 0, 0, 0))
    # Stock 3:2 (1616x1080) -> untouched native auto-fit (mode=1, 640x428@(0,26))
    assert run_case(0x04C65F28, 2, 0, 1616, 1080) == (1, (0, 26, 640, 428))


def test_fit_playback_real_0x034f132c_and_live_tables() -> None:
    """End-to-end Unicorn emulation of Hooks 44..46 -> aspect_playback_layout -> real 0x034c5f18 -> 0x034f132c
    using live geometry_table (0x04c65150) & LCD/EVF selector tables up to the 0x014C CP VDF packet."""
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, 0x300000)

    mu.mem_map(0x01650000, 0x01F10000, UC_PROT_ALL)
    mu.mem_write(0x01650000, PATCHED_BYTES[0x01650000:0x03560000])
    mu.mem_map(0x04C65000, 0x00003000, UC_PROT_ALL)
    mu.mem_write(0x04C65000, PATCHED_BYTES[0x04C65000:0x04C68000])
    mu.mem_map(0x051A8000, 0x0000C000, UC_PROT_ALL)
    mu.mem_write(0x051A8000, PATCHED_BYTES[0x05F58000:0x05F60000])
    mu.mem_write(0x051B0000, PATCHED_BYTES[0x05F60000:0x05F61000])
    mu.mem_map(0x03683000, 0x1000, UC_PROT_ALL)
    mu.mem_map(0x0910F000, 0x1000, UC_PROT_ALL)
    mu.mem_map(SCRATCH_BASE, 0x00020000, UC_PROT_ALL)
    mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)

    ret_insn = struct.pack("<I", 0xD65F03C0)
    mu.mem_write(STOP_ADDR, ret_insn)
    for stub in (0x03683324, 0x036833E4, 0x01794224, 0x01794280, 0x034E552C, 0x034E349C):
        mu.mem_write(stub, ret_insn)

    ipc_msgs: list[tuple[int, bytes]] = []

    def on_ipc(uc: Uc, addr: int, size: int, ud: object) -> None:
        if addr == 0x034E552C:
            cmd = uc.reg_read(UC_ARM64_REG_W0)
            msg = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X1), 0x28))
            ipc_msgs.append((cmd, msg))
            _w32(uc, uc.reg_read(UC_ARM64_REG_X3) + 8, 0)
            uc.reg_write(UC_ARM64_REG_W0, 0)
        elif addr == 0x034E349C:
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, on_ipc, begin=0x034E552C, end=0x034E552C)
    mu.hook_add(UC_HOOK_CODE, on_ipc, begin=0x034E349C, end=0x034E349C)

    def run_pb(
        hook_name: str,
        sel_tbl_va: int,
        device: int,
        row_mode: int,
        valid: tuple[int, int, int, int],
        target: tuple[int, int, int, int],
        *,
        aspect_word: int = 0,
        words2: int = 0,
        rot: int = 0,
    ) -> tuple[int, tuple[int, int, int, int]]:
        ipc_msgs.clear()
        args = SCRATCH_BASE + 0x1000
        result = SCRATCH_BASE + 0x1100
        frame = SCRATCH_BASE + 0x2000
        mu.mem_write(STACK_TOP - 0x400, b"\xAA" * 0x400)
        mu.mem_write(
            args,
            struct.pack("<IIIIIIIIQQ", 1, aspect_word, words2, device, row_mode, 0, rot, 0, 0x04C65150, sel_tbl_va),
        )
        _w32(mu, result, 0)
        mu.mem_write(frame, b"\x00" * 0x58)
        mu.mem_write(frame + 0x30, struct.pack("<10H", 1920, 1088, *valid, *target))

        mu.reg_write(UC_ARM64_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM64_REG_LR, STOP_ADDR)
        mu.reg_write(UC_ARM64_REG_X0, args)
        mu.reg_write(UC_ARM64_REG_X1, result)
        mu.reg_write(UC_ARM64_REG_X24, frame)
        mu.emu_start(HOOKS[hook_name], HOOKS[hook_name] + 4, timeout=2_000_000, count=200_000)
        assert len(ipc_msgs) == 1
        cmd, msg = ipc_msgs[0]
        assert cmd == 0x92840747
        assert msg[8] == device
        return msg[9], struct.unpack_from("<4H", msg, 0x14)

    # All 6 decoded custom sizes on LCD (0x04C65D68 dev=1), EVF (0x04C65F28 dev=2), and HDMI (dev=4)
    lcd_expected = {
        (1344, 1080): (54, 0, 532, 480),
        (1264, 1080): (70, 0, 500, 480),
        (1920, 824): (0, 85, 640, 310),
        (1920, 816): (0, 87, 640, 306),
        (1920, 712): (0, 106, 640, 268),
        (1920, 680): (0, 112, 640, 256),
    }
    for (vw, vh), box in lcd_expected.items():
        assert run_pb("44_playback_layout_1", 0x04C65D68, 1, 0, (0, 0, vw, vh), (0, 0, vw, vh)) == (0, box)

    assert run_pb("45_playback_layout_2", 0x04C65F28, 2, 0, (0, 0, 1344, 1080), (0, 0, 1344, 1080)) == (0, (22, 0, 596, 480))
    assert run_pb("45_playback_layout_2", 0x04C65F28, 2, 0, (0, 0, 1264, 1080), (0, 0, 1264, 1080)) == (0, (40, 0, 560, 480))
    assert run_pb("45_playback_layout_2", 0x04C65F28, 2, 0, (0, 0, 1920, 680), (0, 0, 1920, 680)) == (0, (0, 126, 640, 228))

    assert run_pb("46_playback_layout_3", 0x04C65D68, 4, 0, (0, 0, 1344, 1080), (0, 0, 1344, 1080)) == (0, (96, 0, 448, 480))
    assert run_pb("46_playback_layout_3", 0x04C65D68, 4, 0, (0, 0, 1264, 1080), (0, 0, 1264, 1080)) == (0, (110, 0, 420, 480))
    assert run_pb("46_playback_layout_3", 0x04C65D68, 4, 0, (0, 0, 1920, 680), (0, 0, 1920, 680)) == (0, (0, 89, 640, 302))

    # Histogram row 5 stays strictly inside small preview box: LCD=(120,72,256,188), EVF=(104,72,288,188)
    m_h1, b_h1 = run_pb("44_playback_layout_1", 0x04C65D68, 1, 2, (0, 0, 1920, 680), (0, 0, 1920, 680))
    assert m_h1 == 0 and b_h1[0] == 120 and b_h1[2] == 256 and 96 <= b_h1[3] <= 108 and b_h1[1] >= 72
    m_h2, b_h2 = run_pb("45_playback_layout_2", 0x04C65F28, 2, 2, (0, 0, 1344, 1080), (0, 0, 1344, 1080))
    assert m_h2 == 0 and b_h2[1] == 72 and b_h2[3] == 188 and 200 <= b_h2[2] <= 240 and b_h2[0] >= 104

    # Portrait rotation via VDF words[6]=90 swaps vw/vh into pillarbox
    m_rot, b_rot = run_pb("44_playback_layout_1", 0x04C65D68, 1, 0, (0, 0, 1920, 680), (0, 0, 1920, 680), rot=90)
    assert m_rot == 0 and b_rot[1] == 0 and b_rot[3] == 480 and b_rot[2] < 200

    # Pre-fitted frame (target != valid, e.g. portrait pre-fit or route=1), stock 3:2, stock 4:3/16:9/1:1, words[2]=4 bypass
    assert run_pb("44_playback_layout_1", 0x04C65D68, 1, 0, (0, 0, 1616, 1080), (376, 0, 864, 1080)) == (1, (0, 0, 640, 480))
    assert run_pb("44_playback_layout_1", 0x04C65D68, 1, 0, (0, 0, 1616, 1080), (0, 0, 1616, 1080)) == (1, (0, 0, 640, 480))
    assert run_pb("44_playback_layout_1", 0x04C65D68, 1, 0, (0, 0, 1440, 1080), (0, 0, 1440, 1080), aspect_word=2) == (1, (0, 38, 640, 404))
    assert run_pb("44_playback_layout_1", 0x04C65D68, 1, 0, (0, 0, 1920, 680), (0, 0, 1920, 680), words2=4)[0] in (0, 1)


def _read_ext2_resolved_bytes(reader, walk_map: dict, vpath: str) -> bytes:
    cur = vpath
    for _ in range(8):
        ent = walk_map[cur]
        ino = reader.read_inode(ent["ino"])
        if (ino["mode"] & 0xF000) == 0xA000:
            if ino["size"] < 60 and ino["blocks_512"] == 0:
                raw_target = struct.pack("<15I", *ino["blocks"])[: ino["size"]]
            else:
                raw_target = reader.read_file_bytes(ino)
            tgt = raw_target.decode("ascii")
            cur = tgt if tgt.startswith("/") else str(PurePosixPath(cur.rsplit("/", 1)[0]) / tgt)
            continue
        return reader.read_file_bytes(ino)
    raise RuntimeError(f"Symlink loop resolving {vpath}")


def _elf_dt_needed(raw: bytes) -> list[str]:
    with ELFFile(BytesIO(raw)) as elf:
        for seg in elf.iter_segments():
            if seg.header["p_type"] == "PT_DYNAMIC":
                return [t.needed for t in seg.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
    return []


def test_sony_qemu_ld_2_25_dlopen_appfw_and_libmpr_vma_and_dladdr(tmp_path: Path) -> None:
    """R1 P0 verification on real Sony 4.9.337-scel+ QEMU (-m 24576) + stock /lib/ld-2.25.so:
    1. Pre-maps a 64 KiB high-address canary filled with 0xA7C2CA5E5A5AA5A5;
    2. Loads unmodified patched libmpr.so and 100 MiB appFw.so + all 41 real Sony DT_NEEDED .so
       libraries via stock nflasha7:/lib/ld-2.25.so;
    3. Proves [l_addr, l_addr + 0x098a2000) has ZERO interleaved external VMAs ([vdso]/[vvar]/
       ld-2.25.so/libc-2.25.so/libmpr.so/canary), canary is 100% intact, and dladdr() returns
       non-zero with dli_fbase == l_addr across all 4 PT_LOAD segments (incl. Aspect6 RX/RW & .bss).
    """
    for p in (WORKSPACE / "guard/tools", WORKSPACE / "scripts"):
        ps = str(p)
        if ps not in sys.path:
            sys.path.insert(0, ps)
    import run_sony_kernel_qemu as rk  # noqa: WPS433
    from extract_targets import Ext2Reader  # noqa: WPS433

    patched_appfw = PATCHED_SO.read_bytes()
    patched_mpr = (WORKSPACE / "aspect6/mpr/out/libmpr.so").read_bytes()
    assert len(patched_appfw) == 100012032

    # Collect full transitive DT_NEEDED closure from read-only nflasha7 (/lib) & nflasha15 (/usr/lib)
    lib_entries: dict[str, bytes] = {
        "usr/lib/libmpr.so": patched_mpr,
        "usr/lib/appFw.so": patched_appfw,
    }
    visited: set[str] = {"libmpr.so", "appFw.so"}
    queue: list[bytes] = [patched_mpr, patched_appfw]

    with (
        Ext2Reader(rk.PART_DIR / "nflasha7") as a7,
        Ext2Reader(rk.PART_DIR / "nflasha15") as a15,
    ):
        w7 = a7.walk()
        w15 = a15.walk()
        libdl_bytes = _read_ext2_resolved_bytes(a7, w7, "/lib/libdl-2.25.so")
        lib_entries["lib/libdl-2.25.so"] = libdl_bytes
        while queue:
            cur_elf = queue.pop()
            for needed in _elf_dt_needed(cur_elf):
                if needed in visited:
                    continue
                visited.add(needed)
                k7 = f"/lib/{needed}"
                if k7 in w7:
                    dep_bytes = _read_ext2_resolved_bytes(a7, w7, k7)
                    # Base entries already provide ld-2.25.so / libc-2.25.so / libcrypt-2.25.so
                    if needed not in ("ld-linux-aarch64.so.1", "libc.so.6", "libcrypt.so.1", "libdl.so.2"):
                        lib_entries[f"lib/{needed}"] = dep_bytes
                    queue.append(dep_bytes)
                elif k7 in w15:
                    dep_bytes = _read_ext2_resolved_bytes(a15, w15, k7)
                    lib_entries[f"usr/lib/{needed}"] = dep_bytes
                    queue.append(dep_bytes)
                else:
                    raise AssertionError(f"Unresolved Sony DT_NEEDED: {needed}")

    # On the live camera, im.elf preloads ~150 IMDB modules (libcrypto.so.3, libFsys.so, libux.so, ...)
    # with RTLD_GLOBAL before dlopen(libmpr.so) & dlopen(appFw.so). Synthesize a tiny RTLD_GLOBAL
    # weak-symbol stub .so for all non-glibc/libstdc++ SHN_UNDEF symbols so stock /lib/ld-2.25.so
    # maps & relocates the 100% bit-for-bit unmodified libmpr.so and 100 MiB appFw.so cleanly.
    core_sonames = {
        "lib/libdl-2.25.so",
        "lib/libpthread.so.0",
        "lib/libm.so.6",
        "lib/librt.so.1",
        "lib/libgcc_s.so.1",
        "usr/lib/libstdc++.so.6",
    }
    core_blobs = [v for k, v in lib_entries.items() if k in core_sonames]
    with Ext2Reader(rk.PART_DIR / "nflasha7") as a7:
        w7 = a7.walk()
        for base_so in ("/lib/ld-2.25.so", "/lib/libc-2.25.so", "/lib/libcrypt-2.25.so"):
            core_blobs.append(_read_ext2_resolved_bytes(a7, w7, base_so))
    defined_syms: set[str] = set()
    for blob in core_blobs:
        with ELFFile(BytesIO(blob)) as e:
            ds = e.get_section_by_name(".dynsym")
            if not ds:
                continue
            for sym in ds.iter_symbols():
                if sym.name and sym["st_shndx"] != "SHN_UNDEF":
                    defined_syms.add(sym.name)
    needed_stubs: dict[str, tuple[str, int]] = {}
    for blob in lib_entries.values():
        with ELFFile(BytesIO(blob)) as e:
            ds = e.get_section_by_name(".dynsym")
            if not ds:
                continue
            for sym in ds.iter_symbols():
                if (
                    sym.name
                    and sym["st_shndx"] == "SHN_UNDEF"
                    and sym["st_info"]["bind"] != "STB_WEAK"
                    and sym.name not in defined_syms
                ):
                    st_type = sym["st_info"]["type"]
                    st_size = max(int(sym["st_size"]), 64)
                    prev = needed_stubs.get(sym.name)
                    if prev is None or st_size > prev[1]:
                        needed_stubs[sym.name] = (st_type, st_size)

    _local_venv = WORKSPACE / ".venv/bin/python"
    venv_py = _local_venv if _local_venv.exists() else Path(sys.executable)
    stub_s = tmp_path / "libimdb_stub.S"
    stub_so = tmp_path / "libimdb_stub.so"
    asm_lines = [".text", ".balign 4"]
    bss_lines = [".bss", ".balign 16"]
    for sname, (stype, ssize) in sorted(needed_stubs.items()):
        if stype == "STT_OBJECT":
            bss_lines.extend([
                ".balign 16",
                f".weak {sname}",
                f".type {sname}, @object",
                f".size {sname}, {ssize}",
                f"{sname}:",
                f"  .zero {ssize}",
            ])
        else:
            asm_lines.extend([
                f".weak {sname}",
                f".type {sname}, @function",
                f"{sname}:",
                "  mov x0, #0",
                "  ret",
            ])
    stub_s.write_text("\n".join(asm_lines + bss_lines) + "\n", encoding="utf-8")
    subprocess.run(
        [
            str(venv_py), "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu.2.25",
            "-shared", "-nostdlib", str(stub_s), "-o", str(stub_so),
        ],
        check=True,
        capture_output=True,
    )
    lib_entries["lib/libimdb_stub.so"] = stub_so.read_bytes()

    probe_c = tmp_path / "ap_ld225_probe.c"
    audit_c = tmp_path / "libap_audit.c"
    probe_elf = tmp_path / "ap_ld225_probe.elf"
    audit_so = tmp_path / "libap_audit.so"

    audit_c.write_text(
        r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uintptr_t g_appfw_base = 0;
static uintptr_t g_mpr_base = 0;

unsigned int la_version(unsigned int version) {
    return version;
}

unsigned int la_objopen(struct link_map *map, Lmid_t lmid, uintptr_t *cookie) {
    (void)lmid;
    (void)cookie;
    if (map && map->l_name) {
        if (strstr(map->l_name, "appFw.so") != NULL) {
            g_appfw_base = (uintptr_t)map->l_addr;
        } else if (strstr(map->l_name, "libmpr.so") != NULL) {
            g_mpr_base = (uintptr_t)map->l_addr;
        }
    }
    return 0;
}

void la_activity(uintptr_t *cookie, unsigned int flag) {
    (void)cookie;
    if (flag != LA_ACT_CONSISTENT) {
        return;
    }
    const char *mode = getenv("AP_AUDIT_TARGET");
    if (!mode) {
        return;
    }
    int want_appfw = (strcmp(mode, "appfw") == 0);
    uintptr_t target_base = want_appfw ? g_appfw_base : g_mpr_base;
    if (target_base == 0) {
        return;
    }

    uint64_t canary_addr = 0;
    int cfd = open("/tmp/canary_addr.bin", O_RDONLY);
    if (cfd < 0 || read(cfd, &canary_addr, sizeof(canary_addr)) != sizeof(canary_addr)) {
        printf("LD225_ERR canary_addr_read\n");
        fflush(stdout);
        _exit(2);
    }
    close(cfd);

    const volatile uint64_t *canary = (const volatile uint64_t *)(uintptr_t)canary_addr;
    for (size_t i = 0; i < (0x10000 / sizeof(uint64_t)); i++) {
        if (canary[i] != 0xA7C2CA5E5A5AA5A5ULL) {
            printf("LD225_ERR canary_corrupted mode=%s idx=%zu val=0x%llx\n",
                   mode, i, (unsigned long long)canary[i]);
            fflush(stdout);
            _exit(3);
        }
    }

    if (want_appfw) {
        static const uintptr_t appfw_probes[6] = {
            0x0165cfb8ULL, /* PHDR[0] orig RX .text */
            0x051a8200ULL, /* PHDR[1] Aspect6 RX code */
            0x051b0000ULL, /* PHDR[2] Aspect6 RW table */
            0x051b1100ULL, /* PHDR[2] Aspect6 .bss */
            0x051b7718ULL, /* PHDR[3] orig RW .data */
            0x098a1cc0ULL  /* PHDR[3] tail of .bss before 0x098a1cd0 */
        };
        for (size_t i = 0; i < 6; i++) {
            Dl_info info;
            memset(&info, 0, sizeof(info));
            const void *probe = (const void *)(g_appfw_base + appfw_probes[i]);
            int rc = dladdr(probe, &info);
            if (rc == 0 || (uintptr_t)info.dli_fbase != g_appfw_base) {
                printf("LD225_ERR appfw_dladdr idx=%zu off=0x%lx rc=%d fbase=%p exp=0x%lx\n",
                       i, (unsigned long)appfw_probes[i], rc, info.dli_fbase, (unsigned long)g_appfw_base);
                fflush(stdout);
                _exit(4);
            }
        }

        puts("LD225_MAPS_BEGIN");
        FILE *fp = fopen("/proc/self/maps", "r");
        if (!fp) {
            puts("LD225_ERR maps_open");
            fflush(stdout);
            _exit(6);
        }
        char line[512];
        while (fgets(line, sizeof(line), fp) != NULL) {
            fputs(line, stdout);
        }
        fclose(fp);
        puts("LD225_MAPS_END");
        printf("LD225_APPFW_PASS appfw_base=0x%lx canary=0x%llx\n",
               (unsigned long)g_appfw_base, (unsigned long long)canary_addr);
        fflush(stdout);
        _exit(0);
    } else {
        static const uintptr_t mpr_probes[2] = {
            0x0007b088ULL, /* libmpr orig .text */
            0x002f9000ULL  /* libmpr Aspect6 RX cave */
        };
        for (size_t i = 0; i < 2; i++) {
            Dl_info info;
            memset(&info, 0, sizeof(info));
            int rc = dladdr((const void *)(g_mpr_base + mpr_probes[i]), &info);
            if (rc == 0 || (uintptr_t)info.dli_fbase != g_mpr_base) {
                printf("LD225_ERR mpr_dladdr idx=%zu rc=%d fbase=%p exp=0x%lx\n",
                       i, rc, info.dli_fbase, (unsigned long)g_mpr_base);
                fflush(stdout);
                _exit(5);
            }
        }
        printf("LD225_MPR_PASS mpr_base=0x%lx canary=0x%llx\n",
               (unsigned long)g_mpr_base, (unsigned long long)canary_addr);
        fflush(stdout);
        _exit(0);
    }
}
""",
        encoding="utf-8",
    )

    probe_c.write_text(
        r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *so_path = (argc > 1 && strcmp(argv[1], "mpr") == 0)
        ? "/usr/lib/libmpr.so"
        : "/usr/lib/appFw.so";
    void *hs = dlopen("/lib/libimdb_stub.so", RTLD_NOW | RTLD_GLOBAL);
    if (!hs) {
        printf("LD225_ERR dlopen_stub: %s\n", dlerror());
        return 9;
    }
    void *canary = mmap(NULL, 0x10000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (canary == MAP_FAILED) {
        puts("LD225_ERR mmap_canary");
        return 10;
    }
    uint64_t *words = (uint64_t *)canary;
    for (size_t i = 0; i < (0x10000 / sizeof(uint64_t)); i++) {
        words[i] = 0xA7C2CA5E5A5AA5A5ULL;
    }
    uint64_t addr = (uint64_t)(uintptr_t)canary;
    int fd = open("/tmp/canary_addr.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, &addr, sizeof(addr)) != sizeof(addr)) {
        puts("LD225_ERR write_canary_addr");
        return 11;
    }
    close(fd);

    void *h = dlopen(so_path, RTLD_LAZY);
    if (!h) {
        printf("LD225_ERR dlopen(%s): %s\n", so_path, dlerror());
        return 12;
    }
    puts("LD225_MAIN_REACHED");
    return 0;
}
""",
        encoding="utf-8",
    )

    subprocess.run(
        [
            str(venv_py), "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu.2.25",
            "-shared", "-fPIC", "-O2", str(audit_c), "-ldl", "-o", str(audit_so),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            str(venv_py), "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu.2.25",
            "-O2", str(probe_c), "-ldl", "-o", str(probe_elf),
        ],
        check=True,
        capture_output=True,
    )

    vmlinux_path, rt_files = rk.ensure_sony_assets()
    extra_files = [
        ("sbin/ap_ld225_probe.elf", probe_elf.read_bytes(), 0o755),
        ("lib/libap_audit.so", audit_so.read_bytes(), 0o755),
        *[(rel, data, 0o755) for rel, data in sorted(lib_entries.items())],
    ]
    init_sh = """#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o size=64m tmpfs /tmp
AP_AUDIT_TARGET=mpr LD_LIBRARY_PATH=/lib:/usr/lib LD_AUDIT=/lib/libap_audit.so /sbin/ap_ld225_probe.elf mpr
echo "AP_LD225_MPR_RC=$?"
AP_AUDIT_TARGET=appfw LD_LIBRARY_PATH=/lib:/usr/lib LD_AUDIT=/lib/libap_audit.so /sbin/ap_ld225_probe.elf appfw
echo "AP_LD225_APPFW_RC=$?"
poweroff -f
"""
    entries = rk.build_base_entries(rt_files, init_sh, shim_elf=None, extra_files=extra_files)
    entries.append(rk.CpioEntry("lib/libdl.so.2", 0o120777, b"libdl-2.25.so"))
    cpio_bytes = rk.build_cpio_newc(entries)

    qemu = rk.shutil.which("qemu-system-aarch64") or str(rk.QEMU_BIN)
    with tempfile.TemporaryDirectory(prefix="a7c2_ap_ld225_") as td:
        td_path = Path(td)
        initrd_path = td_path / "initramfs.cpio"
        initrd_path.write_bytes(cpio_bytes)
        dtb_path, _ = rk.build_patched_dtb(len(cpio_bytes), td_path / "virt.dtb")
        res = rk.run_qemu_process(
            [
                qemu, "-machine", "virt,secure=off", "-cpu", "cortex-a35", "-smp", "1",
                "-m", "24576", "-nodefaults", "-display", "none", "-monitor", "none",
                "-serial", "stdio", "-nic", "none", "-no-reboot",
                "-device", f"loader,file={dtb_path},addr=0x400002000",
                "-device", f"loader,file={vmlinux_path},addr=0x400080000,force-raw=on",
                "-device", f"loader,file={initrd_path},addr=0x440000000,force-raw=on",
                "-device", "loader,addr=0x400080000,cpu-num=0",
            ],
            timeout_sec=120,
        )

    assert res.saw_power_down and not res.timed_out, res.log[-4000:]
    assert "LD225_ERR" not in res.log, res.log[-4000:]
    assert "AP_LD225_MPR_RC=0" in res.log
    assert "AP_LD225_APPFW_RC=0" in res.log

    mpr_line = next(
        (ln for ln in res.log.splitlines() if ln.startswith("LD225_MPR_PASS ")),
        None,
    )
    pass_line = next(
        (ln for ln in res.log.splitlines() if ln.startswith("LD225_APPFW_PASS ")),
        None,
    )
    assert mpr_line is not None and pass_line is not None, res.log[-4000:]
    mpr_kv = dict(tok.split("=", 1) for tok in mpr_line.split()[1:])
    kv = dict(tok.split("=", 1) for tok in pass_line.split()[1:])
    mpr_base = int(mpr_kv["mpr_base"], 16)
    mpr_canary = int(mpr_kv["canary"], 16)
    assert mpr_canary + 0x10000 <= mpr_base or mpr_canary >= mpr_base + 0x002FA000

    appfw_base = int(kv["appfw_base"], 16)
    canary_addr = int(kv["canary"], 16)
    appfw_end = appfw_base + 0x098A2000  # page-aligned allocend 0x098a1cd0

    # Canary must NOT lie inside [appfw_base, appfw_base + 0x098a2000)
    assert canary_addr + 0x10000 <= appfw_base or canary_addr >= appfw_end

    lines = res.log.splitlines()
    m_start = lines.index("LD225_MAPS_BEGIN") + 1
    m_end = lines.index("LD225_MAPS_END")
    overlapping_vmas = []
    for raw_vma in lines[m_start:m_end]:
        parts = raw_vma.split()
        lo_s, hi_s = parts[0].split("-")
        v_lo, v_hi = int(lo_s, 16), int(hi_s, 16)
        pathname = parts[5] if len(parts) >= 6 else ""
        if v_lo < appfw_end and v_hi > appfw_base:
            overlapping_vmas.append((v_lo, v_hi, parts[1], pathname))
            assert pathname in ("", "/usr/lib/appFw.so"), (
                f"External VMA interleaved inside appFw.so span [{appfw_base:#x}, {appfw_end:#x}): {raw_vma}"
            )

    # Verify all 4 PT_LOAD regions (orig RX, Aspect6 RX, Aspect6 RW + anon .bss, orig RW + anon .bss) are mapped inside span
    assert any(
        lo <= appfw_base and hi >= appfw_base + 0x051A6000 and "x" in perm and path == "/usr/lib/appFw.so"
        for lo, hi, perm, path in overlapping_vmas
    )
    assert any(
        lo <= appfw_base + 0x051A8000 and hi >= appfw_base + 0x051B0000 and "x" in perm and path == "/usr/lib/appFw.so"
        for lo, hi, perm, path in overlapping_vmas
    )
    assert any(
        lo <= appfw_base + 0x051B0000 and hi >= appfw_base + 0x051B1000 and "w" in perm and path == "/usr/lib/appFw.so"
        for lo, hi, perm, path in overlapping_vmas
    )
    assert any(
        lo <= appfw_base + 0x051B1000 and hi >= appfw_base + 0x051B2000 and "w" in perm and path == ""
        for lo, hi, perm, path in overlapping_vmas
    )
    assert any(
        lo <= appfw_base + 0x098A1000 and hi >= appfw_end and "w" in perm and path == ""
        for lo, hi, perm, path in overlapping_vmas
    )
