"""Offline fixture and CLI checks. Mutations only touch private temporary copies."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import pytest

from aspect6.config.offline_paths import (
    WORKSPACE, find_string_uxc_dir, get_profile_config, load_spec, validate_language_table,
)
from aspect6.resources.build_resources import parse_string_uxc, parse_uxd_records
from aspect6.tools.preflight_baseline import main, run_preflight

STOCK = WORKSPACE / "backups/stock_201_20261028/original"
DEV = WORKSPACE / "backups/gate1_live_20261123_full_primary/original"
TOOL = Path(__file__).with_name("preflight_baseline.py")
IMAGE = "image_00_32_IPSX.uxc"
LANG = "string_english_horizontal.uxc"


@pytest.fixture
def baseline(tmp_path):
    with TemporaryDirectory(dir=tmp_path) as directory:
        yield shutil.copytree(STOCK, Path(directory) / "original")


def flip(path, offset):
    with path.open("r+b") as stream:
        stream.seek(offset)
        value = stream.read(1)[0]
        stream.seek(offset)
        stream.write(bytes([value ^ 1]))


def occupy_slot(path, slot):
    """Move a valid record so the only defect is occupancy, not a broken descriptor."""
    data = bytearray(path.read_bytes())
    if path.name == IMAGE:
        _, _, rows = parse_uxd_records(data)
        row = rows[1]
        old, offset, key_base = row["index"], row["offset"], 0x1A000000
    else:
        _, _, key_base, entries = parse_string_uxc(data)
        old = next(iter(entries))
        offset = entries[old][0]
    word = struct.unpack_from("<H", data, 16 + 2 * old)[0]
    struct.pack_into("<H", data, 16 + 2 * old, 0xFFFF)
    struct.pack_into("<H", data, 16 + 2 * slot, word)
    struct.pack_into("<I", data, offset, key_base + slot)
    path.write_bytes(data)


def cli(baseline, tmp_path, expected_exit):
    out = tmp_path / "result.json"
    md = tmp_path / "result.md"
    proc = subprocess.run(
        [sys.executable, "-B", str(TOOL), "--baseline-dir", str(baseline),
         "--official-dir", str(WORKSPACE / "extracted/targets"),
         "--json-out", str(out), "--md-out", str(md)],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == expected_exit, proc.stderr
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["classification"] in md.read_text(encoding="utf-8")
    return report


@pytest.mark.parametrize(("root", "profile", "ap_count", "cp_count"), [
    (STOCK, "stock_201", 0, 0),
    (DEV, "dev_custom_looks_201", 38, 37),
])
def test_known_profiles(root, profile, ap_count, cp_count):
    spec = load_spec()
    config = get_profile_config(spec, profile)
    report = run_preflight(root)
    assert report["live_device_enabled"] is False
    assert report["classification"] == profile
    assert report["conflicts"] == []
    assert report["target_count"] == 73
    assert report["core_hashes"] == config["core_hashes"]
    assert report["string_baseline_table_sha256"] == config["string_baseline_table_sha256"]
    assert report["strings"]["count"] == 68
    assert report["image"]["occupied_custom_look_slots"] == config["preserved_image_slots"]
    looks = report["strings"]["occupied_custom_look_slots"]
    assert len(looks) == (68 if config["requires_custom_looks"] else 0)
    assert all(slots == config["preserved_string_slots"] for slots in looks.values())
    for side, hooks, count in (("ap", 45, ap_count), ("cp", 14, cp_count)):
        result = report[side]
        assert result["hook_count"] == hooks
        assert result["diff_span_count"] == len(result["diff_spans"]) == count
        assert result["overlaps"] == []
        if root == DEV:
            source = WORKSPACE / f"aspect6/{side}/re/{side}_a7c2_201_map.json"
            expected = json.loads(source.read_text())["custom_look_preservation"]
            assert result["total_diff_bytes"] == expected["total_diff_bytes"]
            assert [(s["off_start"], s["off_end"]) for s in result["diff_spans"]] == [
                (s["off_start"], s["off_end"]) for s in expected["spans"]
            ]


def test_non_overlapping_change(baseline, tmp_path):
    flip(baseline / "cpapp-b.bin", 0x8000)
    report = run_preflight(baseline)
    assert report["classification"] == "compatible_custom_201"
    assert report["conflicts"] == []
    assert report["cp"]["diff_span_count"] == 1
    assert report["cp"]["diff_spans"][0]["off_start"] == "0x8000"
    assert report["cp"]["diff_spans"][0]["off_end"] == "0x8001"
    assert cli(baseline, tmp_path, 0) == report


@pytest.mark.parametrize(("filename", "offset", "code", "details"), [
    ("appFw.so", 0x167919C, "hook_preimage_mismatch", {"site": "01_option_reg"}),
    # The CP map uses VAs. The file begins at VA 0x108000.
    ("cpapp-b.bin", 0x11B800 - 0x108000, "nonzero_cave", {"va": "0x11b800"}),
    (IMAGE, 16 + 2 * 7808, "image_slot_occupied", {"slot": 7808}),
    ("uxc/" + LANG, 16 + 2 * 998, "string_slot_occupied", {"slot": 998}),
])
def test_blocked_cli(baseline, tmp_path, filename, offset, code, details):
    if "slot" in details:
        occupy_slot(baseline / filename, details["slot"])
    else:
        flip(baseline / filename, offset)
    report = run_preflight(baseline)
    assert report["classification"] == "conflict_blocked"
    expected = {"file": Path(filename).name, "code": code, "offset": hex(offset), **details}
    assert any(expected.items() <= conflict.items() for conflict in report["conflicts"])
    if "slot" in details:
        assert len(report["conflicts"]) == 1
    assert cli(baseline, tmp_path, 2) == report


def test_language_profiles_and_legacy(monkeypatch):
    monkeypatch.delenv("ASPECT6_PROFILE", raising=False)
    spec = load_spec()
    dev = get_profile_config(spec)
    assert dev["core_hashes"] == spec["live_baseline_hashes"]
    assert dev["string_baseline_table_sha256"] == spec["string_baseline_table_sha256"]
    table = json.loads((DEV.parent / "gate1_manifest.json").read_text())["phase_a_backups"]["uxc_files"]
    validate_language_table(spec, table)
    validate_language_table({"string_baseline_table_sha256": spec["string_baseline_table_sha256"]}, table)
    monkeypatch.setenv("ASPECT6_PROFILE", "stock_201")
    assert get_profile_config(spec) == get_profile_config(spec, "stock_201")
    stock = json.loads((STOCK.parent / "gate1_manifest.json").read_text())["phase_a_backups"]["uxc_files"]
    validate_language_table(spec, stock)
    with pytest.raises(ValueError):
        validate_language_table(spec, table)
    validate_language_table(spec, table, "dev_custom_looks_201")
    custom = get_profile_config(spec, "custom_201")
    assert custom["strict_hash_match"] is custom["requires_custom_looks"] is False
    assert custom["core_hashes"] == get_profile_config(spec, "stock_201")["core_hashes"]
    with pytest.raises(ValueError):
        get_profile_config(spec, "unknown")
    record = table[LANG]
    validate_language_table(spec, {**table, LANG: {**record, "sha256": "A" * 64}}, "custom_201")
    for bad in ({"bytes": 0}, {"bytes": True}, {"sha256": "g" * 64}, {"sha256": "0" * 63}):
        with pytest.raises(ValueError):
            validate_language_table(spec, {**table, LANG: {**record, **bad}}, "custom_201")
    table["string_unknown.uxc"] = table.pop(LANG)
    with pytest.raises(ValueError):
        validate_language_table(spec, table, "custom_201")


def test_custom_string_layout_and_optional_inputs(baseline, tmp_path):
    (baseline / "bootin.elf").unlink()
    uxc = find_string_uxc_dir(baseline)
    assert uxc == baseline / "uxc"
    assert find_string_uxc_dir(uxc) == uxc
    uxc = uxc.rename(baseline / "resources")
    assert find_string_uxc_dir(baseline) == uxc
    missing = tmp_path / "no-official"
    report = run_preflight(baseline, missing)
    assert report["classification"] == "stock_201"
    assert report["ap"]["diff_span_count"] is report["cp"]["diff_span_count"] is None
    _, _, _, entries = parse_string_uxc((uxc / LANG).read_bytes())
    pos = next(start + 4 for start, _, raw in entries.values() if raw[4] > 1)
    flip(uxc / LANG, pos)
    assert run_preflight(baseline, missing)["classification"] == "compatible_custom_201"
    (uxc / LANG).unlink()
    report = run_preflight(baseline)
    assert report["classification"] == "conflict_blocked"
    assert LANG in str(report["conflicts"])


def test_coalesced_overlap_even_with_intact_preimage(baseline):
    hook = 0x167919C
    for offset in (hook - 1, hook + 4):
        flip(baseline / "appFw.so", offset)
    report = run_preflight(baseline)
    assert report["classification"] == "conflict_blocked"
    assert report["conflicts"] == [{
        "file": "appFw.so", "code": "patch_overlap", "site": "01_option_reg",
        "offset": hex(hook), "end": hex(hook + 4),
    }]


def test_pinned_checks_without_official_files(baseline, tmp_path):
    for offset in (18, 64 + 5 * 56, 0x5A4EC7C, 0x5983618, 0xE36008 + 16,
                   0x5A4ECA0, 0x33D1914):
        flip(baseline / "appFw.so", offset)
    for va in (0x4981A6, 0x610B44, 0x610B2C, 0x612E50, 0x11D3FF, 0xC2F48F):
        flip(baseline / "cpapp-b.bin", va - 0x108000)
    flip(baseline / "av-cam.bin", 32)
    (baseline / "libmpr.so").write_bytes(b"short")
    report = run_preflight(baseline, tmp_path / "absent")
    assert report["classification"] == "conflict_blocked"
    assert {c.get("site") for c in report["conflicts"]} >= {
        "AArch64 ET_DYN", "PHDR[5]", "leaf33.count", "leaf33_commit_ptr.rela.dyn",
        "leaf33_get_ptr.data", "46_playback_layout_3", "15_prerev_1012", "mmu_boot_wx_wrapper",
        "mmu_stock_rw_1", "mmu_stock_rw_2", "bss", "boot_wrapper",
    }
    assert {(c["file"], c["code"]) for c in report["conflicts"]} >= {
        ("appFw.so", "option_table_mismatch"), ("av-cam.bin", "hash_mismatch"),
        ("libmpr.so", "size_mismatch"),
    }


def test_report_cannot_overwrite_input_or_other_report(tmp_path):
    root = tmp_path / "input"
    root.mkdir()
    original = root / "cpapp-b.bin"
    original.write_bytes(b"unchanged")
    report = tmp_path / "output"
    alias = tmp_path / "alias"
    alias.symlink_to(original)
    for dest in (original, alias, report):
        with pytest.raises(SystemExit) as exc:
            main(["--baseline-dir", str(root), "--json-out", str(dest), "--md-out", str(report)])
        assert exc.value.code == 2
        assert original.read_bytes() == b"unchanged"
        assert not report.exists()


def test_wrong_resource_sizes_and_short_donor(baseline):
    image = baseline / IMAGE
    data = bytearray(image.read_bytes())
    donor = parse_uxd_records(data)[2][0]
    struct.pack_into("<I", data, donor["offset"] + donor["relative_field"] - 4, 359)
    image.write_bytes(data[:-1])
    with (baseline / "uxc" / LANG).open("ab") as stream:
        stream.write(b"\0")
    report = run_preflight(baseline)
    assert report["classification"] == "conflict_blocked"
    assert {(c["file"], c["code"]) for c in report["conflicts"]} >= {
        (IMAGE, "size_mismatch"), (LANG, "size_mismatch"), (IMAGE, "invalid_donor"),
    }


def test_shared_donor_payload_is_a_conflict(baseline):
    image = baseline / IMAGE
    data = bytearray(image.read_bytes())
    donor, other = parse_uxd_records(data)[2][:2]
    struct.pack_into("<I", data, other["offset"] + other["relative_field"],
                     donor["payload"] - other["offset"] - 4)
    image.write_bytes(data)
    report = run_preflight(baseline)
    assert report["classification"] == "conflict_blocked"
    assert report["conflicts"] == [{
        "file": IMAGE, "code": "donor_overlap", "slot": other["index"], "offset": hex(donor["payload"]),
    }]
