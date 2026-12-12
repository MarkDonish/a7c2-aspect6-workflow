#!/usr/bin/env python3
"""Parser and Markdown renderer for Gate 1 binary probe reports (A7G1R001)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import zlib

GATE1_REPORT_MAGIC = b"A7G1R001"
GATE1_ABI_VERSION = 1
GATE1_HEADER_SIZE = 64
GATE1_HEADER_STRUCT = struct.Struct("<8sIIII16sqiiII")
GATE1_TLV_STRUCT = struct.Struct("<HHI")

FLAG_PRELOAD_ABSENT = 1 << 0
FLAG_JBUSY_ABSENT = 1 << 1
FLAG_ALL_HASHES_OK = 1 << 2
FLAG_NONCE_OK = 1 << 3

TLV_NAMES: dict[int, str] = {
    0x0001: "PROC_SELF_STATUS",
    0x0002: "PROC_VERSION",
    0x0003: "PROC_MOUNTS",
    0x0004: "PROC_MODULES",
    0x0005: "PROC_PARTITIONS",
    0x0006: "PROC_FILESYSTEMS",
    0x0007: "PROC_UPTIME",
    0x0008: "PROC_SELF_CMDLINE",
    0x0009: "PROC_SELF_MAPS_FILTERED",
    0x000A: "SYS_POWER_WBI",
    0x000B: "PROC_UDM_INFO",
    0x000C: "DEV_AND_SYS_LIST",
    0x000D: "SETTING_TREE",
    0x000E: "STATFS_ENTRIES",
    0x000F: "BLOCK_SUPERBLOCK_PROBES",
    0x0010: "FILE_SHA256_ENTRIES",
    0x0011: "PROC_KEY_PIDS",
    0x0012: "PRECHECK_ERRNOS",
}

CORE_HASH_PATHS = (
    "/usr/bin/bootin.elf",
    "/usr/lib/appFw.so",
    "/usr/lib/libmpr.so",
    "/system/av-cam.bin",
    "/cp/cpapp-b.bin",
    "/usr/share/app/image_00_32_IPSX.uxc",
)


def _parse_statfs(text: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 6:
            raise ValueError(f"Malformed STATFS_ENTRIES line: {line!r}")
        path = parts[0]
        rc, f_bsize, f_blocks, f_bfree, f_bavail = (int(x) for x in parts[1:])
        out[path] = {
            "rc": rc,
            "f_bsize": f_bsize,
            "f_blocks": f_blocks,
            "f_bfree": f_bfree,
            "f_bavail": f_bavail,
            "free_bytes": f_bsize * f_bfree if rc == 0 else 0,
            "avail_bytes": f_bsize * f_bavail if rc == 0 else 0,
        }
    return out


def _parse_block_probes(text: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 6:
            raise ValueError(f"Malformed BLOCK_SUPERBLOCK_PROBES line: {line!r}")
        dev, open_rc_s, read_bytes_s, fs_guess, head16_hex, ext2_magic_hex = parts
        out[dev] = {
            "open_rc": int(open_rc_s),
            "read_bytes": int(read_bytes_s),
            "fs_guess": fs_guess,
            "head16_hex": head16_hex,
            "ext2_magic_hex": ext2_magic_hex,
        }
    return out


def _parse_file_hashes(text: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 4:
            raise ValueError(f"Malformed FILE_SHA256_ENTRIES line: {line!r}")
        path, rc_s, size_s, sha256_hex = parts
        out[path] = {
            "rc": int(rc_s),
            "size": int(size_s),
            "sha256": sha256_hex,
        }
    return out


def _parse_kv_errnos(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = int(v.strip())
    return out


def _parse_stat_lines(dev_and_sys_text: str) -> dict[str, dict]:
    stats: dict[str, dict] = {}
    in_stat = False
    for line in dev_and_sys_text.splitlines():
        if line.strip() == "[STAT]":
            in_stat = True
            continue
        if in_stat and line.startswith("["):
            in_stat = False
            continue
        if in_stat and "\t" in line:
            parts = line.split("\t")
            path = parts[0]
            kv = {}
            for item in parts[1:]:
                if "=" in item:
                    k, v = item.split("=", 1)
                    kv[k] = v
            stats[path] = {
                "rc": int(kv.get("rc", "-1")),
                "size": int(kv.get("size", "0")),
                "mode": kv.get("mode", "0x0"),
            }
    return stats


def _check_usr_mount_ro(proc_mounts_text: str) -> bool:
    rows = [line.split() for line in proc_mounts_text.splitlines()]
    usr_rows = [parts for parts in rows if len(parts) >= 2 and parts[1] == "/usr"]
    if len(usr_rows) != 1 or len(usr_rows[0]) < 4:
        return False
    options = usr_rows[0][3].split(",")
    return options[0] == "ro" and "rw" not in options


def _build_q1_q4_assessment(
    sections: dict[str, str],
    block_probes: dict[str, dict],
    file_hashes: dict[str, dict],
    safety_checks: dict[str, bool],
) -> dict[str, dict]:
    fs_text = sections.get("PROC_FILESYSTEMS", "")
    supported_fs = [
        line.split()[-1]
        for line in fs_text.splitlines()
        if line.strip()
    ]
    mmca1 = block_probes.get("/dev/mmca1", {})
    mmca2 = block_probes.get("/dev/mmca2", {})
    ext2_kernel = "ext2" in supported_fs
    vfat_kernel = "vfat" in supported_fs

    if mmca2.get("open_rc") == 0 and mmca2.get("fs_guess") == "EXT2" and ext2_kernel:
        q1_status = "PASS_EXT2_READY"
        q1_summary = "Both /dev/mmca2 (EXT2 magic verified) and kernel ext2 support are present for Track A MS_BIND."
    elif mmca1.get("open_rc") == 0 and mmca1.get("fs_guess") in ("FAT", "FAT32") and vfat_kernel:
        q1_status = "PASS_VFAT_ONLY"
        q1_summary = "/dev/mmca1 FAT/FAT32 readable and vfat supported; ext2 partition not detected."
    elif mmca1.get("open_rc") == 0 or mmca2.get("open_rc") == 0:
        q1_status = "PARTIAL"
        q1_summary = "Block device opened read-only, check filesystem/partition layout for Track A vs Track B fallback."
    else:
        q1_status = "UNAVAILABLE"
        q1_summary = "SD card block nodes unreadable; Track B Reverse-Delta fallback applies."

    dev_sys_text = sections.get("DEV_AND_SYS_LIST", "")
    bin_stats = _parse_stat_lines(dev_sys_text)
    key_pids_text = sections.get("PROC_KEY_PIDS", "")
    setting_text = sections.get("SETTING_TREE", "")
    wbi_text = sections.get("SYS_POWER_WBI", "")

    sen_exists = bin_stats.get("/usr/bin/sen.elf", {}).get("rc") == 0
    bootin_exists = bin_stats.get("/usr/bin/bootin.elf", {}).get("rc") == 0
    bootin_real_exists = bin_stats.get("/usr/bin/bootin.real.elf", {}).get("rc") == 0
    q2_status = "READY" if (sen_exists and bootin_exists) else "PARTIAL"
    q2_summary = (
        f"sen.elf={'present' if sen_exists else 'missing'}, "
        f"bootin.elf={'present' if bootin_exists else 'missing'}, "
        f"bootin.real.elf={'present' if bootin_real_exists else 'missing'}; "
        f"key_pids={len([l for l in key_pids_text.splitlines() if l.strip()])}"
    )

    udm_text = sections.get("PROC_UDM_INFO", "")
    upm_present = "[FILE /proc/udm/upm_bootmode rc=0]" in udm_text
    gpio_exists = bin_stats.get("/usr/bin/gpioctrl.elf", {}).get("rc") == 0
    q3_status = "OBSERVED_UDM" if upm_present else "NO_UDM_IN_ENV"
    q3_summary = (
        f"upm_bootmode={'readable' if upm_present else 'absent/unmounted'}, "
        f"gpioctrl.elf={'present' if gpio_exists else 'missing'}"
    )

    maps_text = sections.get("PROC_SELF_MAPS_FILTERED", "")
    q4_status = "PASS" if safety_checks["all_hashes_ok"] else "INCOMPLETE"
    q4_summary = (
        f"core_hashes_ok={safety_checks['all_hashes_ok']} ({sum(1 for p in CORE_HASH_PATHS if file_hashes.get(p, {}).get('rc') == 0)}/{len(CORE_HASH_PATHS)}), "
        f"maps_hits={len([l for l in maps_text.splitlines() if l.strip()])}"
    )

    return {
        "Q1": {
            "status": q1_status,
            "summary": q1_summary,
            "evidence": {
                "supported_filesystems": supported_fs,
                "mmca1": mmca1,
                "mmca2": mmca2,
            },
        },
        "Q2": {
            "status": q2_status,
            "summary": q2_summary,
            "evidence": {
                "binaries": bin_stats,
                "wbi": wbi_text.strip(),
                "dmode_present": "[FILE /setting/mode/dmode rc=0" in setting_text,
            },
        },
        "Q3": {
            "status": q3_status,
            "summary": q3_summary,
            "evidence": {
                "upm_bootmode_readable": upm_present,
                "gpioctrl_present": gpio_exists,
            },
        },
        "Q4": {
            "status": q4_status,
            "summary": q4_summary,
            "evidence": {
                "all_hashes_ok": safety_checks["all_hashes_ok"],
                "key_pids": [l for l in key_pids_text.splitlines() if l.strip()],
                "maps_filtered_lines": [l for l in maps_text.splitlines() if l.strip()],
            },
        },
    }


def parse_gate1_report(raw: bytes, expected_nonce: bytes | None = None) -> dict:
    if len(raw) < GATE1_HEADER_SIZE:
        raise ValueError(f"Report too short: {len(raw)} bytes < {GATE1_HEADER_SIZE}")

    (
        magic,
        version,
        header_size,
        payload_size,
        payload_crc32,
        nonce_bytes,
        unlink_rc,
        parent_pid,
        child_pid,
        euid,
        flags,
    ) = GATE1_HEADER_STRUCT.unpack_from(raw, 0)

    if magic != GATE1_REPORT_MAGIC:
        raise ValueError(f"Bad magic: {magic!r}, expected {GATE1_REPORT_MAGIC!r}")
    if version != GATE1_ABI_VERSION:
        raise ValueError(f"Unsupported version: {version}")
    if header_size != GATE1_HEADER_SIZE:
        raise ValueError(f"Bad header_size: {header_size}")
    if len(raw) != header_size + payload_size:
        raise ValueError(
            f"Length mismatch: got {len(raw)} bytes, expected {header_size + payload_size}"
        )

    payload = raw[header_size:]
    calc_crc = zlib.crc32(payload) & 0xFFFFFFFF
    if calc_crc != payload_crc32:
        raise ValueError(
            f"Payload CRC-32 mismatch: got 0x{calc_crc:08x}, header 0x{payload_crc32:08x}"
        )

    if expected_nonce is not None:
        if len(expected_nonce) != 16:
            raise ValueError(f"expected_nonce must be 16 bytes, got {len(expected_nonce)}")
        if (flags & FLAG_NONCE_OK) == 0:
            raise ValueError("Header FLAG_NONCE_OK bit is not set")
        if nonce_bytes != expected_nonce:
            raise ValueError(
                f"Nonce mismatch: report={nonce_bytes.hex()} expected={expected_nonce.hex()}"
            )

    sections: dict[str, str] = {}
    offset = 0
    while offset < len(payload):
        if offset + GATE1_TLV_STRUCT.size > len(payload):
            raise ValueError(f"Truncated TLV header at payload offset {offset}")
        tlv_type, _tlv_flags, tlv_len = GATE1_TLV_STRUCT.unpack_from(payload, offset)
        offset += GATE1_TLV_STRUCT.size
        if offset + tlv_len > len(payload):
            raise ValueError(
                f"Truncated TLV payload for type 0x{tlv_type:04x} at offset {offset}"
            )
        tlv_data = payload[offset : offset + tlv_len]
        offset += tlv_len
        name = TLV_NAMES.get(tlv_type, f"UNKNOWN_0x{tlv_type:04X}")
        sections[name] = tlv_data.decode("utf-8", errors="replace")

    statfs = _parse_statfs(sections.get("STATFS_ENTRIES", ""))
    block_probes = _parse_block_probes(sections.get("BLOCK_SUPERBLOCK_PROBES", ""))
    file_hashes = _parse_file_hashes(sections.get("FILE_SHA256_ENTRIES", ""))
    errnos = _parse_kv_errnos(sections.get("PRECHECK_ERRNOS", ""))

    preload_ok = bool(flags & FLAG_PRELOAD_ABSENT) and errnos.get("etc_ld_so_preload_rc") == -2
    jbusy_ok = bool(flags & FLAG_JBUSY_ABSENT) and errnos.get("tmp_jbusy_rc") == -2
    all_hashes_ok = bool(flags & FLAG_ALL_HASHES_OK) and all(
        file_hashes.get(p, {}).get("rc") == 0 and len(file_hashes.get(p, {}).get("sha256", "")) == 64
        for p in CORE_HASH_PATHS
    )
    nonce_ok = expected_nonce is not None and nonce_bytes == expected_nonce

    safety_checks = {
        "self_unlinked": unlink_rc == 0,
        "euid_zero": euid == 0,
        "detached_child": child_pid > 0 and parent_pid > 0 and child_pid != parent_pid,
        "preload_absent": preload_ok,
        "jbusy_absent": jbusy_ok,
        "usr_mount_ro": _check_usr_mount_ro(sections.get("PROC_MOUNTS", "")),
        "all_hashes_ok": all_hashes_ok,
        "nonce_verified": nonce_ok,
    }

    header = {
        "magic": magic.decode("ascii"),
        "version": version,
        "header_size": header_size,
        "payload_size": payload_size,
        "payload_crc32": payload_crc32,
        "nonce_hex": nonce_bytes.hex(),
        "nonce_status": "verified" if nonce_ok else "not_provided",
        "nonce_ascii": nonce_bytes.decode("ascii", errors="replace").rstrip("\x00"),
        "unlink_rc": unlink_rc,
        "parent_pid": parent_pid,
        "child_pid": child_pid,
        "euid": euid,
        "flags": flags,
    }

    q1_q4 = _build_q1_q4_assessment(sections, block_probes, file_hashes, safety_checks)

    return {
        "header": header,
        "sections": sections,
        "statfs": statfs,
        "block_probes": block_probes,
        "file_hashes": file_hashes,
        "safety_checks": safety_checks,
        "q1_q4_assessment": q1_q4,
    }


def render_gate1_markdown(parsed: dict) -> str:
    hdr = parsed["header"]
    safety = parsed["safety_checks"]
    lines: list[str] = [
        "# Gate 1 Read-Only Live Probe Report",
        "",
        "## Header",
        f"- **Magic / Version**: `{hdr['magic']}` v{hdr['version']} (`{hdr['header_size']}` B header, `{hdr['payload_size']}` B payload, CRC-32 `0x{hdr['payload_crc32']:08x}`)",
        f"- **Nonce**: `{hdr['nonce_ascii']}` (`{hdr['nonce_hex']}`)",
        f"- **PIDs / EUID**: `parent_pid={hdr['parent_pid']}`, `child_pid={hdr['child_pid']}`, `euid={hdr['euid']}`, `unlink_rc={hdr['unlink_rc']}`, `flags=0x{hdr['flags']:x}`",
        "",
        "## Safety Checks",
        "| Check | Status |",
        "|---|---|",
    ]
    for k, ok in safety.items():
        status = "PASS" if ok else "FAIL"
        if k == "nonce_verified" and hdr.get("nonce_status") == "not_provided":
            status = "NOT VERIFIED"
        lines.append(f"| `{k}` | {status} |")

    lines.extend(["", "## Filesystem Usage (`statfs`)", "| Mount | rc | bsize | free_bytes | avail_bytes |", "|---|---:|---:|---:|---:|"])
    for path, info in parsed["statfs"].items():
        lines.append(
            f"| `{path}` | {info['rc']} | {info['f_bsize']} | {info['free_bytes']} | {info['avail_bytes']} |"
        )

    lines.extend(["", "## Block Superblock Probes (`O_RDONLY`)", "| Device | open_rc | read_bytes | fs_guess | head16 | ext2_magic |", "|---|---:|---:|---|---|---|"])
    for dev, info in parsed["block_probes"].items():
        lines.append(
            f"| `{dev}` | {info['open_rc']} | {info['read_bytes']} | `{info['fs_guess']}` | `{info['head16_hex']}` | `{info['ext2_magic_hex']}` |"
        )

    lines.extend(["", "## Core Binary SHA-256 Baseline", "| Path | rc | Size | SHA-256 |", "|---|---:|---:|---|"])
    for path, info in parsed["file_hashes"].items():
        lines.append(f"| `{path}` | {info['rc']} | {info['size']} | `{info['sha256']}` |")

    lines.extend(["", "## Q1-Q4 Assessment"])
    for qid in ("Q1", "Q2", "Q3", "Q4"):
        q = parsed["q1_q4_assessment"][qid]
        lines.append(f"- **{qid} (`{q['status']}`)**: {q['summary']}")

    lines.extend(["", "## Key Raw Sections"])
    for sec_name in (
        "PROC_VERSION",
        "SYS_POWER_WBI",
        "PROC_UDM_INFO",
        "PROC_KEY_PIDS",
        "PRECHECK_ERRNOS",
    ):
        if sec_name in parsed["sections"]:
            lines.append(f"### `{sec_name}`")
            lines.append("```")
            lines.append(parsed["sections"][sec_name].rstrip("\n"))
            lines.append("```")

    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Parse Gate 1 binary report (A7G1R001)")
    ap.add_argument("--input", type=Path, required=True, help="Path to binary a7c2_gate1.report")
    ap.add_argument("--nonce", type=str, default=None, help="Expected 16-byte ASCII nonce")
    ap.add_argument("--out-md", type=Path, default=None, help="Optional Markdown output path")
    ap.add_argument("--out-json", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    exp_nonce = args.nonce.encode("ascii") if args.nonce is not None else None
    parsed = parse_gate1_report(args.input.read_bytes(), expected_nonce=exp_nonce)
    md = render_gate1_markdown(parsed)

    if args.out_json is not None:
        args.out_json.write_text(json.dumps(parsed, indent=2) + "\n", encoding="utf-8")
    if args.out_md is not None:
        args.out_md.write_text(md, encoding="utf-8")
    if args.out_md is None and args.out_json is None:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
