"""Anchor & RE map invariant tests for Sony A7C II 2.01 cpapp-b.bin."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import scan_cp_anchors

RE_DIR = Path(__file__).resolve().parent
MAP_PATH = RE_DIR / "cp_a7c2_201_map.json"


@pytest.fixture(scope="module")
def cp_re_map() -> dict:
    assert scan_cp_anchors.main() == 0
    return json.loads(MAP_PATH.read_text(encoding="utf-8"))


def test_cp_baseline_identity_and_custom_looks(cp_re_map: dict) -> None:
    assert cp_re_map["binary"]["size"] == 18090880
    assert cp_re_map["binary"]["sha256"] == "3b2454be230f7b155a986651336c628de7d3172dddf6b7bbcd7da064d6f2600b"
    clp = cp_re_map["custom_look_preservation"]
    assert clp["status"] == "PROVEN"
    assert clp["coalesced_span_count"] == 37
    assert clp["zero_overlap_with_aspect6_writes"] is True


def test_cp_caves_and_mmu_rwx(cp_re_map: dict) -> None:
    for cname in ("text_rodata", "bss", "boot_wrapper"):
        cave = cp_re_map["caves"][cname]
        assert cave["status"] == "PROVEN"
        assert cave["all_zero"] is True
    assert len(cp_re_map["mmu_boot_rwx_patches"]) == 1
    mp = cp_re_map["mmu_boot_rwx_patches"][0]
    assert mp["id"] == "mmu_boot_wx_wrapper"
    assert mp["va"] == "0x00610b44"
    assert mp["status"] == "PROVEN"


def test_cp_callees_and_all_14_hooks(cp_re_map: dict) -> None:
    callees = cp_re_map["callees"]
    assert callees["native_memcpy"]["isa"] == "ARM" and callees["native_memcpy"]["requires_arm_veneer"]
    assert callees["native_heif_memcpy"]["isa"] == "ARM" and callees["native_heif_memcpy"]["requires_arm_veneer"]
    assert callees["native_bzero"]["isa"] == "ARM" and callees["native_bzero"]["requires_arm_veneer"]
    for tname in ("native_capture_copy", "native_get_image_size", "native_pool_release", "native_prereview_format"):
        assert callees[tname]["isa"] == "THUMB"
        assert not callees[tname]["requires_arm_veneer"]

    hooks = cp_re_map["hooks"]
    assert len(hooks) == 14
    assert all(hook["va"] != "0x00b0f8aa" for hook in hooks)
    for h in hooks:
        assert h["status"] == "PROVEN"
