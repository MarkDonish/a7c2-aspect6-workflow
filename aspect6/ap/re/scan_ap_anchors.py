#!/usr/bin/env python3
"""Offline reverse-engineering verifier & header generator for A7C II 2.01 appFw.so.

Verifies a selected offline 2.01 appFw.so:
  - Baseline identity and coalesced spans vs extracted/targets/appFw.so
  - ELF64 PHDR layout (unmapped VA gap 0x051a8000..0x051b7000, section headers < 0x5f58000)
  - Stock 4-row aspect_option_table (0x05993618, 184 B stride), Leaf 33, 4 .rela.dyn entries
  - All 58 native A7C2 symbols (PLT stubs, model accessors, preview/selection/fn/menu/autoreview)
  - All 45 in-place AArch64 B/BL hook sites via Capstone disassembly
  - All 158 (0x9e) primary and alternate widget factory allocation sizes

Redirect both the map and the widget header with --out-dir.
"""
from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Run without Python -O: binary invariant checks are required")

ASPECT6_LIVE_DEVICE_ENABLED = False

RE_DIR = Path(__file__).resolve().parent
AP_DIR = RE_DIR.parent
WORKSPACE = AP_DIR.parents[1]
sys.path.insert(0, str(WORKSPACE / "aspect6/config"))
from offline_paths import SPEC_PATH, check_output, load_spec, write_output  # noqa: E402

_input_paths = load_spec()["paths"]
LIVE_AP = Path(_input_paths["live_baseline_dir"]) / "appFw.so"
ORIG_AP = Path(_input_paths["official_extracted_dir"]) / "appFw.so"
OUT_JSON = RE_DIR / "ap_a7c2_201_map.json"
OUT_WIDGET_H = AP_DIR / "src/native_widget_allocation.h"
DEFAULT_PROFILE = "dev_custom_looks_201"
PROFILES = (DEFAULT_PROFILE, "stock_201", "custom_201")
STOCK_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"


def cli_args(description: str) -> dict:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--profile", choices=PROFILES, default=DEFAULT_PROFILE)
    parser.add_argument("--baseline-dir", type=Path)
    parser.add_argument("--out-dir", type=Path)
    return vars(parser.parse_args())


def resolve_profile(spec: dict, profile: str, baseline_dir: Path | None) -> tuple[Path, str | None]:
    if profile not in PROFILES:
        raise ValueError(f"Unknown AP profile: {profile!r}")
    if ASPECT6_LIVE_DEVICE_ENABLED or spec["live_device_enabled"] is not False:
        raise RuntimeError("Only offline AP scans are supported")
    config = spec.get("profiles", {}).get(profile) or {}
    key = "/usr/lib/appFw.so"
    if profile == DEFAULT_PROFILE:
        default = spec["paths"]["live_baseline_dir"]
        expected = spec["live_baseline_hashes"][key]["sha256"]
    else:
        default = config.get("default_baseline_dir", "backups/stock_201_20261028/original")
        expected = STOCK_SHA256 if profile == "stock_201" else None
    if expected and config.get("core_hashes", {}).get(key, {}).get("sha256", expected) != expected:
        raise ValueError("Inconsistent appFw.so profile hash")
    root = WORKSPACE / os.environ.get("ASPECT6_DATA_ROOT", ".")
    return (baseline_dir or root / default) / LIVE_AP.name, expected


def output_dir(profile: str, out_dir: Path | None) -> Path | None:
    if profile not in PROFILES:
        raise ValueError(f"Unknown AP profile: {profile!r}")
    if out_dir is None and profile != DEFAULT_PROFILE:
        return AP_DIR / f"out_{profile}"
    return out_dir


def _diff_spans(data: bytes, original: bytes) -> tuple[int, list[dict]]:
    """Skip matching blocks and coalesce changes separated by at most 64 equal bytes."""
    count = 0
    ranges = []
    for start in range(0, len(data), 65536):
        block = data[start:start + 65536]
        if block == original[start:start + 65536]:
            continue
        for pos, value in enumerate(block, start):
            if value == original[pos]:
                continue
            count += 1
            if not ranges or pos > ranges[-1][1] + 64:
                ranges.append([pos, pos + 1])
            else:
                ranges[-1][1] = pos + 1
    return count, [{"off_start": hex(a), "off_end": hex(b), "bytes": b - a} for a, b in ranges]


def va2off(va: int) -> int:
    if va < 0x051A6CFF:
        return va
    if va >= 0x051B7718:
        return va - 0x10000
    raise ValueError(f"VA 0x{va:08x} is in unmapped PHDR0..PHDR1 gap")


def _extract_factory_alloc(data: bytes, md: Cs, entry_va: int) -> int | None:
    """Extract allocation byte delta from a single widget factory function."""
    if not entry_va or entry_va >= 0x051A6000:
        return None
    insns = list(md.disasm(data[entry_va : entry_va + 0x280], entry_va))
    mov_imms: dict[str, int] = {}
    for j, ins in enumerate(insns):
        if ins.mnemonic == "mov" and ", #" in ins.op_str:
            reg, rhs = [x.strip() for x in ins.op_str.split(",", 1)]
            if reg.startswith("w") and rhs.startswith("#"):
                try:
                    mov_imms[reg] = int(rhs[1:], 0)
                except ValueError:
                    pass
        if ins.mnemonic == "add":
            parts = [x.strip() for x in ins.op_str.split(",")]
            if len(parts) == 3 and parts[0] == parts[1] and parts[0].startswith("w"):
                val = None
                if parts[2].startswith("#"):
                    val = int(parts[2][1:], 0)
                elif parts[2] in mov_imms:
                    val = mov_imms[parts[2]]
                if val is not None and val > 0:
                    window = insns[j + 1 : j + 4]
                    if any(w.mnemonic == "cmp" for w in window) and any(
                        w.mnemonic == "str" for w in window
                    ):
                        return val
    return None


def scan(write_files: bool = True, *, profile: str = DEFAULT_PROFILE,
         baseline_dir: Path | None = None, out_dir: Path | None = None) -> dict:
    return scan_input(write_files, profile, baseline_dir, out_dir)[1]


def scan_input(write_files: bool, profile: str, baseline_dir: Path | None,
               out_dir: Path | None) -> tuple[bytes, dict]:
    """Return the exact bytes verified by the scanner alongside their map."""
    spec = load_spec(SPEC_PATH)
    source, expected = resolve_profile(spec, profile, baseline_dir)
    dest = output_dir(profile, out_dir)
    map_path = OUT_JSON if dest is None else dest / OUT_JSON.name
    header_path = OUT_WIDGET_H if dest is None else dest / OUT_WIDGET_H.name
    if write_files and dest is not None:
        check_output(dest, directory=True)
        protected = (LIVE_AP.parent, ORIG_AP.parent, WORKSPACE / "backups",
                     WORKSPACE / "extracted", WORKSPACE / "refs", RE_DIR, OUT_WIDGET_H.parent)
        resolved = dest.resolve()
        if (resolved == source.resolve().parent or any(resolved.is_relative_to(p.resolve()) for p in protected)
                or (profile != DEFAULT_PROFILE and resolved == AP_DIR / "out")):
            raise ValueError("AP output overlaps a protected directory")
    if not source.is_file() or source.stat().st_size != 99960744:
        raise ValueError("Invalid appFw.so size")
    live = source.read_bytes()
    orig = ORIG_AP.read_bytes()
    assert len(live) == len(orig) == 99960744
    if hashlib.sha256(orig).hexdigest() != STOCK_SHA256 or spec["official_baseline_hashes"]["appFw.so"] != STOCK_SHA256:
        raise ValueError("Unrecognized official appFw.so preimage")
    live_sha = hashlib.sha256(live).hexdigest()
    if expected is not None and live_sha != expected:
        raise ValueError(f"Unsupported appFw.so preimage for {profile}")

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    # 1. Custom-look spans between live and official appFw.so
    diff_count, spans = _diff_spans(live, orig)
    if profile == "stock_201":
        assert not spans, "Stock appFw.so differs from official"

    def check_anchor(off: int, length: int, name: str) -> None:
        if live[off:off + length] != orig[off:off + length]:
            raise ValueError(f"{name} preimage mismatch at {off:#x}")

    # 2. Verify ELF layout & PLT symbols
    check_anchor(0, 7, "ELF identification")
    check_anchor(16, 8, "AArch64 shared object")
    check_anchor(52, 12, "ELF header layout")
    check_anchor(0x40, 6 * 56, "PHDR layout")
    check_anchor(0x5F540E8 + 6 * 64, 64, ".rela.dyn header")
    check_anchor(va2off(0x05993618), 4 * 184, "aspect_option_table")
    check_anchor(va2off(0x05A5EC70), 0x48, "Leaf 33")
    with ELFFile(BytesIO(live)) as elf:
        hdr = elf.header
        assert elf.elfclass == 64 and elf.little_endian and hdr["e_machine"] == "EM_AARCH64"
        assert hdr["e_phentsize"] == 56
        assert hdr["e_phoff"] == 0x40
        assert hdr["e_phnum"] == 6
        rx, rw = elf.get_segment(0), elf.get_segment(1)
        assert rx["p_vaddr"] + rx["p_memsz"] <= 0x051A8000
        assert rw["p_vaddr"] >= 0x051B7000
        assert hdr["e_shoff"] == 0x5F540E8 < 0x5F58000
        assert hdr["e_shnum"] == 27
        plt_sec = elf.get_section_by_name(".plt")
        rela_plt = elf.get_section_by_name(".rela.plt")
        dynsym = elf.get_section_by_name(".dynsym")
        plt_va = plt_sec["sh_addr"]
        plt_by_name: dict[str, int] = {}
        for idx, rel in enumerate(rela_plt.iter_relocations()):
            name = dynsym.get_symbol(rel["r_info_sym"]).name
            plt_by_name[name] = plt_va + 0x20 + idx * 0x10

        rela_dyn = elf.get_section_by_name(".rela.dyn")
        ra_off, ra_sz = rela_dyn["sh_offset"], rela_dyn["sh_size"]

    # 3. Verify 4 .rela.dyn entries for Leaf 33 (0x05a5ec70..)
    assert struct.unpack_from("<I", live, va2off(0x05A5EC7C))[0] == 4
    expected_relas = [
        ("leaf33_table_ptr", 0x00E35FA8, 0x05A5EC80, 0x05993618),
        ("leaf33_get_ptr", 0x00E35FD8, 0x05A5ECA0, 0x01BE1110),
        ("leaf33_set_ptr", 0x00E35FF0, 0x05A5ECA8, 0x01BF3E64),
        ("leaf33_commit_ptr", 0x00E36008, 0x05A5ECB0, 0x01C2462C),
    ]
    rela_records = []
    for name, foff, r_off, r_add in expected_relas:
        got_off, got_info, got_add = struct.unpack_from("<QQq", live, foff)
        assert (got_off, got_info, got_add) == (r_off, 0x403, r_add), f"{name} mismatch"
        assert ra_off <= foff <= ra_off + ra_sz - 24 and (foff - ra_off) % 24 == 0
        rela_records.append({
            "name": name,
            "rela_file_off": hex(foff),
            "r_offset": hex(r_off),
            "r_info": hex(got_info),
            "orig_addend": hex(r_add),
        })

    # 4. Verify PLT symbols + native A7C2 symbols
    plt_checks = {
        "native_rename": (0x0165D0B0, "rename"),
        "native_open": (0x0165D3C0, "open"),
        "native_read": (0x0165D4B0, "read"),
        "native_write": (0x0165E550, "write"),
        "native_close": (0x0165F430, "close"),
        "native_fsync": (0x0165F5C0, "fsync"),
        "native_selection_widget_position": (0x0165F2A0, "_ZN2ux6wgtsys6Widget11setLocalPosERKNS_4core7Vector2E"),
        "native_selection_rect_position": (0x0165E500, "_ZN2ux6gfxeng6Sprite10setRectPosEtRKNS_4core7Vector2E"),
        "native_selection_rect_size": (0x0165F6C0, "_ZN2ux6gfxeng6Sprite11setRectSizeEtff"),
        "native_selection_rect_color": (0x0165DC50, "_ZN2ux6gfxeng6Sprite12setRectColorEtRKN6stella6CColorE"),
        "native_selection_widget_mode": (0x01660490, "_ZN2ux6wgtsys6Widget7setModeENS0_10WidgetModeE"),
    }
    for sym, (va, mangled) in plt_checks.items():
        check_anchor(va, 16, sym)
        assert plt_by_name[mangled] == va, f"PLT {sym}: expected 0x{va:x}, got 0x{plt_by_name[mangled]:x}"

    native_symbols: dict[str, int] = {sym: va for sym, (va, _) in plt_checks.items()}
    code_symbols = {
        "native_aspect_get": (0x01BE1110, "stp"),
        "native_aspect_set": (0x01BF3E64, "stp"),
        "native_aspect_commit": (0x01C2462C, "stp"),
        "native_model_lock": (0x02E06CC0, None),
        "native_model_unlock": (0x02E068CC, None),
        "native_yuv_x": (0x0287E910, "adrp"),
        "native_yuv_y": (0x0287E938, "adrp"),
        "native_yuv_w": (0x0287E960, "adrp"),
        "native_yuv_h": (0x0287E988, "adrp"),
        "native_output": (0x0287FFB8, "adrp"),
        "native_panel_aspect": (0x0288D798, "adrp"),
        "native_mode": (0x0285F040, "adrp"),
        "native_still_aspect": (0x02866064, "adrp"),
        "native_orientation": (0x0289DB00, "adrp"),
        "native_display_mapping": (0x02861C74, "adrp"),
        "native_guide_producer": (0x023E6F5C, "ldr"),
        "native_guide_producer_body": (0x023E717C, "sub"),
        "native_guide_update_body": (0x017D0EEC, "mov"),
        "native_guide_destructor_body": (0x017D0F60, "mov"),
        "native_guide_fit": (0x017D0C98, "ldr"),
        "native_guide_portrait": (0x017D0724, "ldr"),
        "native_still_display_allow": (0x023E7290, "ldr"),
        "native_still_display_deny": (0x023E6F78, "ldr"),
        "native_capability_first_body": (0x020E69D0, "mov"),
        "native_capability_second_body": (0x020F6328, "mov"),
        "native_list_body": (0x01B58434, "stp"),
        "native_size_alias_body": (0x01B648CC, "cmp"),
        "native_option_apply_body": (0x01B5CB70, "mov"),
        "native_option_gate_body": (0x01B6B3D8, "adrp"),
        "native_still_format_trace": (0x036825D0, "mov"),
        "native_option_register": (0x01C22738, "stp"),
        "native_option_parent_register": (0x01C23088, "stp"),
        "native_option_alias_pri_fwd_register": (0x01C23C90, "stp"),
        "native_option_alias_pri_rev_register": (0x01C23E84, "stp"),
        "native_option_alias_fwd_register": (0x01C2414C, "stp"),
        "native_option_alias_rev_register": (0x01C24340, "stp"),
        "native_review_layout": (0x034C5F18, "stp"),
        "native_still_size_body": (0x02D46DC0, "mov"),
        "native_album_scale": (0x03040638, "stp"),
        "native_album_final_scale": (0x0303F4CC, "stp"),
        "native_album_backdrop_gate": (0x02D486C0, "cmn"),
        "native_hw_jdec": (0x034C7F18, "stp"),
        "native_album_scale_yuv": (0x034C7F58, "stp"),
        "native_album_fill": (0x030417B8, "stp"),
        "native_display_config": (0x034C5174, "stp"),
    }
    for sym, (va, expected_mnem) in code_symbols.items():
        check_anchor(va, 4, sym)
        ins = next(md.disasm(live[va : va + 4], va))
        if expected_mnem is not None:
            assert ins.mnemonic == expected_mnem, f"{sym} @ 0x{va:08x}: got {ins.mnemonic} {ins.op_str}"
        native_symbols[sym] = va

    native_symbols["native_option_table"] = 0x05993618
    native_symbols["native_vga_layout_table"] = 0x05BA4DE8
    check_anchor(va2off(0x05BA4DE8), 8, "native_vga_layout_table")
    assert len(native_symbols) == 58  # 11 PLT + 45 code + 2 data = 58 native_* symbols

    # 5. All 45 in-place hook sites verified with Capstone
    hook_specs = [
        ("01_option_reg", 0x0167919C, "bl", "#0x1c22738", "bl", "aspect_ap_option_register"),
        ("02_parent_reg", 0x016792A8, "bl", "#0x1c23088", "bl", "aspect_ap_option_parent_register"),
        ("03_alias_fwd_reg", 0x0167DBD8, "bl", "#0x1c2414c", "bl", "aspect_ap_option_alias_fwd_register"),
        ("04_alias_rev_reg", 0x0167DC18, "bl", "#0x1c24340", "bl", "aspect_ap_option_alias_rev_register"),
        ("05_option_gate", 0x01B6B3D4, "stp", "x29, x30, [sp, #-0x20]!", "b", "aspect_ap_option_gate"),
        ("06_list_builder", 0x01B58430, "sub", "sp, sp, #0x830", "b", "aspect_ap_list_text_hook"),
        ("07_size_alias", 0x01B648C8, "sub", "w0, w0, #0x7e", "b", "aspect_ap_size_alias"),
        ("08_option_apply", 0x01B5CB6C, "stp", "x29, x30, [sp, #-0x20]!", "b", "aspect_ap_option_apply"),
        ("09_native_domain", 0x02866074, "ret", "", "b", "aspect_ap_native_domain"),
        ("10_serializer_hook", 0x03547288, "ldr", "w1, [x19, #8]", "bl", "aspect_ap_serializer_hook"),
        ("11_serializer_trace", 0x03548828, "bl", "#0x36825d0", "bl", "aspect_ap_serializer_trace"),
        ("12_preview_bind_first", 0x01D2B4E4, "blr", "x8", "bl", "aspect_preview_bind_first"),
        ("13_preview_bind_second", 0x01DBC1BC, "blr", "x8", "bl", "aspect_preview_bind_second"),
        ("14_preview_rot_first", 0x01CA4BC0, "blr", "x8", "bl", "aspect_preview_rotation_first"),
        ("15_preview_rot_second", 0x01CA4AD8, "blr", "x8", "bl", "aspect_preview_rotation_second"),
        ("16_preview_prod_first", 0x01D2B6B4, "bl", "#0x23e6f5c", "bl", "aspect_preview_producer_wrapper"),
        ("17_preview_prod_second", 0x01DBC368, "bl", "#0x23e6f5c", "bl", "aspect_preview_producer_wrapper"),
        ("18_preview_cap_first", 0x020E69CC, "stp", "x29, x30, [sp, #-0x20]!", "b", "aspect_preview_capability_first"),
        ("19_preview_cap_second", 0x020F6324, "stp", "x29, x30, [sp, #-0x20]!", "b", "aspect_preview_capability_second"),
        ("20_preview_disp_gate", 0x023E728C, "cbnz", "w0, #0x23e6f78", "b", "aspect_preview_still_display_gate"),
        ("21_preview_guide_update", 0x017D0EE8, "stp", "x29, x30, [sp, #-0x20]!", "b", "aspect_preview_guide_update"),
        ("22_preview_guide_dtor", 0x017D0F5C, "stp", "x29, x30, [sp, #-0x20]!", "b", "aspect_preview_guide_destructor"),
        ("23_sel_create", 0x01D49F50, "blr", "x8", "bl", "aspect_selection_create"),
        ("24_sel_create_rot", 0x01C9A2D8, "blr", "x8", "bl", "aspect_selection_create"),
        ("25_sel_refresh", 0x01D4A4A8, "blr", "x2", "bl", "aspect_selection_refresh"),
        ("26_fn38_create", 0x01D36BF0, "blr", "x8", "bl", "aspect_fn38_create"),
        ("27_fn38_create_rot", 0x01C9B0D8, "blr", "x8", "bl", "aspect_fn38_create"),
        ("28_fn38_refresh", 0x01D371AC, "blr", "x2", "bl", "aspect_fn38_refresh"),
        ("29_fn76_create", 0x01D9354C, "blr", "x8", "bl", "aspect_fn76_create"),
        ("30_fn76_create_rot", 0x01C9AFF8, "blr", "x8", "bl", "aspect_fn76_create"),
        ("31_fn76_refresh", 0x01D93DF0, "blr", "x2", "bl", "aspect_fn76_refresh"),
        ("32_review_layout_1", 0x030512D4, "bl", "#0x34c5f18", "bl", "aspect_review_layout_hook"),
        ("33_review_layout_2", 0x03051308, "bl", "#0x34c5f18", "bl", "aspect_review_layout_hook"),
        ("34_review_layout_3", 0x03051344, "bl", "#0x34c5f18", "bl", "aspect_review_layout_hook"),
        ("35_still_size", 0x02D46DBC, "stp", "x29, x30, [sp, #-0x10]!", "b", "aspect_native_still_size"),
        ("36_alias_pri_fwd_reg", 0x0167DB58, "bl", "#0x1c23c90", "bl", "aspect_ap_option_alias_pri_fwd_register"),
        ("37_alias_pri_rev_reg", 0x0167DB98, "bl", "#0x1c23e84", "bl", "aspect_ap_option_alias_pri_rev_register"),
        ("38_album_scale", 0x0304268C, "bl", "#0x3040638", "bl", "aspect_album_scale_hook"),
        ("39_album_final_scale", 0x030423BC, "bl", "#0x303f4cc", "bl", "aspect_album_final_scale_hook"),
        ("40_album_backdrop_gate", 0x03041FF4, "bl", "#0x2d486c0", "bl", "aspect_album_backdrop_gate_hook"),
        ("42_album_vga_scale", 0x03041638, "bl", "#0x34c7f58", "bl", "aspect_album_vga_scale_hook"),
        ("43_album_jdec", 0x03041CAC, "bl", "#0x34c7f18", "bl", "aspect_album_jdec_hook"),
        ("44_playback_layout_1", 0x033D1840, "bl", "#0x34c5f18", "bl", "aspect_playback_layout_hook"),
        ("45_playback_layout_2", 0x033D18AC, "bl", "#0x34c5f18", "bl", "aspect_playback_layout_hook"),
        ("46_playback_layout_3", 0x033D1914, "bl", "#0x34c5f18", "bl", "aspect_playback_layout_hook"),
    ]
    hooks = []
    protected_ranges = [(int(sp["off_start"], 16), int(sp["off_end"], 16)) for sp in spans]
    # A coalesced span can cover unchanged bytes between two custom edits.
    count_off = va2off(0x05A5EC7C)
    for lo, hi in ((32, 40), (56, 58), (count_off, count_off + 4)):
        assert all(hi <= ps or lo >= pe for ps, pe in protected_ranges), "AP header/Leaf 33 overlap"
    for r in rela_records:
        ro = int(r["rela_file_off"], 16)
        ro_target = va2off(int(r["r_offset"], 16))
        for ps, pe in protected_ranges:
            assert not (ro < pe and ro + 24 > ps)
            assert not (ro_target < pe and ro_target + 8 > ps)

    for hid, va, mnem, op_str, kind, sym in hook_specs:
        check_anchor(va, 4, hid)
        ins = next(md.disasm(live[va : va + 4], va))
        assert ins.mnemonic == mnem and ins.op_str == op_str, (
            f"{hid} @ 0x{va:08x}: expected {mnem} {op_str!r}, got {ins.mnemonic} {ins.op_str!r}"
        )
        assert abs(va - 0x051A8200) < 0x08000000 - 0x8000, f"{hid} out of ±128MiB range"
        for ps, pe in protected_ranges:
            assert not (va < pe and va + 4 > ps), f"{hid} overlaps custom-look span!"
        hooks.append({
            "id": hid,
            "va": hex(va),
            "before_hex": live[va : va + 4].hex(),
            "before_insn": f"{ins.mnemonic} {ins.op_str}".strip(),
            "branch_kind": kind,
            "target_symbol": sym,
        })

    # 6. Extract all 158 (0x9e) widget factory allocation sizes (both primary & alternate tables)
    t_pri = va2off(0x051B82A0)
    t_alt = va2off(0x051B8790)
    for start in (t_pri, t_alt):
        check_anchor(start, 0x9E * 8, "widget factory table")
    alloc_rows: list[tuple[int, int]] = []
    for idx in range(0x9E):
        p_pri = struct.unpack_from("<Q", live, t_pri + idx * 8)[0]
        p_alt = struct.unpack_from("<Q", live, t_alt + idx * 8)[0]
        b_pri = _extract_factory_alloc(live, md, p_pri)
        b_alt = _extract_factory_alloc(live, md, p_alt)
        for entry, size in ((p_pri, b_pri), (p_alt, b_alt)):
            if live[entry:entry + 0x280] != orig[entry:entry + 0x280]:
                assert size == _extract_factory_alloc(orig, md, entry), f"Widget allocation changed at {entry:#x}"
        assert b_pri is not None and b_pri > 0, f"Widget type 0x{idx:02x} primary failed (fn=0x{p_pri:x})"
        assert b_alt is not None and b_alt > 0, f"Widget type 0x{idx:02x} alt failed (fn=0x{p_alt:x})"
        alloc_rows.append(((b_pri + 127) // 128, (b_alt + 127) // 128))

    if write_files:
        check_output(header_path)
        check_output(map_path)
        header_path.parent.mkdir(parents=True, exist_ok=True)
        h_lines = [
            "/* Auto-generated by aspect6/ap/re/scan_ap_anchors.py from live ILCE-7CM2 2.01 appFw.so. */",
            "#ifndef A7C2_NATIVE_WIDGET_ALLOCATION_H",
            "#define A7C2_NATIVE_WIDGET_ALLOCATION_H",
            "",
            "#include <stdint.h>",
            "",
            f"const uint16_t aspect_native_alloc_units[0x{len(alloc_rows):x}][2] = {{",
        ]
        for idx, (u_pri, u_alt) in enumerate(alloc_rows):
            h_lines.append(f"    {{{u_pri:3d}, {u_alt:3d}}}, /* 0x{idx:02x} */")
        h_lines.extend(["};", "", "#endif"])
        write_output(header_path, "\n".join(h_lines) + "\n")

    payload = {
        "schema": "a7c2_ap_re_map_v1",
        "live_device_enabled": False,
        "binary": {
            "path": source.name,
            "size": len(live),
            "sha256": live_sha,
            "new_rx_segment": {"va": "0x051a8000", "file_off": "0x5f58000", "bytes": 0x8000, "code_start": "0x051a8200"},
            "new_rw_segment": {"va": "0x051b0000", "file_off": "0x5f60000", "bytes": 0x1000, "memsz": 0x2000, "bss_start": "0x051b1000"},
        },
        "custom_look_preservation": {
            "total_diff_bytes": diff_count,
            "coalesced_span_count": len(spans),
            "zero_overlap_with_ap_patches": True,
            "spans": spans,
        },
        "leaf33": {
            "count_va": "0x05a5ec7c",
            "count_off": hex(va2off(0x05A5EC7C)),
            "orig_option_table_va": "0x05993618",
            "row_stride_bytes": 184,
            "orig_rows": 4,
            "new_rows": 10,
            "relas": rela_records,
        },
        "widget_allocations": {
            "count": len(alloc_rows),
            "primary_table_va": "0x051b82a0",
            "alternate_table_va": "0x051b8790",
            "type_0x3d_units": list(alloc_rows[0x3D]),
            "type_0x3a_units": list(alloc_rows[0x3A]),
        },
        "native_symbols": {k: hex(v) for k, v in native_symbols.items()},
        "hooks": hooks,
    }
    if write_files:
        write_output(map_path, json.dumps(payload, indent=2) + "\n")
        print(
            f"[OK] Wrote {map_path} ({len(native_symbols)} native syms, {len(hooks)} hooks PROVEN, "
            f"{len(alloc_rows)}/158 widget factories, {len(spans)} custom-look spans verified)"
        )
    return live, payload


if __name__ == "__main__":
    scan(**cli_args(__doc__))
