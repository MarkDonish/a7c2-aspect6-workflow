#!/usr/bin/env python3
"""Pytest verification of A7C II 2.01 AP RE map and native widget allocations."""
from __future__ import annotations

import json
from pathlib import Path
import re

import scan_ap_anchors as scanner

RE_DIR = Path(__file__).resolve().parent
MAP_PATH = RE_DIR / "ap_a7c2_201_map.json"
WIDGET_H = RE_DIR.parent / "src/native_widget_allocation.h"


def test_ap_re_map_complete_and_clean() -> None:
    payload = scanner.scan(write_files=False)
    on_disk = json.loads(MAP_PATH.read_text(encoding="utf-8"))
    assert on_disk == payload
    assert payload["live_device_enabled"] is False
    assert payload["binary"]["size"] == 99960744
    assert len(payload["native_symbols"]) == 58
    assert len(payload["hooks"]) == 45
    assert len(payload["leaf33"]["relas"]) == 4
    assert payload["custom_look_preservation"]["coalesced_span_count"] == 38
    assert payload["custom_look_preservation"]["total_diff_bytes"] == 411
    assert payload["custom_look_preservation"]["zero_overlap_with_ap_patches"] is True


def test_widget_allocation_header_has_all_158_entries() -> None:
    txt = WIDGET_H.read_text(encoding="utf-8")
    matches = re.findall(r"\{\s*(\d+),\s*(\d+)\}", txt)
    assert len(matches) == 0x9E
    for a, b in matches:
        assert int(a) > 0 and int(b) > 0
