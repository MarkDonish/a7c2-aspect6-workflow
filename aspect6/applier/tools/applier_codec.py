#!/usr/bin/env python3
"""Aspect6 AFD1 codec, v1/v2 worker requests and shared results."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
import sys
import zlib

TOOLS_DIR = Path(__file__).resolve().parent
PHASE1_ROOT = TOOLS_DIR.parents[2]
GUARD_TOOLS_DIR = PHASE1_ROOT / "guard/tools"
if str(GUARD_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(GUARD_TOOLS_DIR))

import ard_tool as at  # noqa: E402

A6_AFD_MAGIC = b"A7AFD001"
A6_REQ_MAGIC = b"A7A6Q001"
A6_REQ_V2_MAGIC = b"A7A6Q002"
A6_RES_MAGIC = b"A7A6R001"
A6_ABI_VERSION = 1
A6_ABI_VERSION_V2 = 2
A6_NONCE_SIZE = 16
A6_MAX_FILES = 128
A6_AFD_MAX_BYTES = 512 * 1024
A6_ARD_MAX_BYTES = 512 * 1024
A6_REQ_SIZE = 240
A6_REQ_V2_SIZE = 244
A6_RES_SIZE = 228

STRUCT_AFD_HDR = struct.Struct("<8sHHIIIII")
STRUCT_AFD_FILE = struct.Struct("<HHIQQ32s32s")
STRUCT_AFD_CHUNK = struct.Struct("<QII")
STRUCT_A6_REQ = struct.Struct("<8sIII16s32s32s64sI32sI32sI")
STRUCT_A6_REQ_V2 = struct.Struct("<8sIII16s32s32s68sI32sI32sI")
STRUCT_A6_RES = struct.Struct("<8sIIiiiqiiII16sQQIIIIiii32s32s32s8s8sI")

assert STRUCT_AFD_HDR.size == 32
assert STRUCT_AFD_FILE.size == 88
assert STRUCT_AFD_CHUNK.size == 16
assert STRUCT_A6_REQ.size == A6_REQ_SIZE
assert STRUCT_A6_REQ_V2.size == A6_REQ_V2_SIZE
assert STRUCT_A6_RES.size == A6_RES_SIZE

A6_OP_PRECHECK = 0
A6_OP_APPLY_DELTA = 1
A6_OP_STAGE_EARLY_BOOT = 2
A6_OP_STAGE_ROLLBACK = 3

A6_OP_NAMES: dict[int, str] = {
    A6_OP_PRECHECK: "A6_OP_PRECHECK",
    A6_OP_APPLY_DELTA: "A6_OP_APPLY_DELTA",
    A6_OP_STAGE_EARLY_BOOT: "A6_OP_STAGE_EARLY_BOOT",
    A6_OP_STAGE_ROLLBACK: "A6_OP_STAGE_ROLLBACK",
}

A6_REQ_FLAG_WBI_DROP = 1 << 0
A6_REQ_FLAG_ALLOW_ALREADY_APPLIED = 1 << 1
A6_REQ_FLAG_ALLOW_MISSING_WBI = 1 << 2

A6_RES_FLAG_PRELOAD_ABSENT = 1 << 0
A6_RES_FLAG_JBUSY_ABSENT = 1 << 1
A6_RES_FLAG_USR_RO_INITIAL = 1 << 2
A6_RES_FLAG_USR_RO_FINAL = 1 << 3
A6_RES_FLAG_M3_GUARD_VERIFIED = 1 << 4
A6_RES_FLAG_ROLLBACK_ARD_INSTALLED = 1 << 5
A6_RES_FLAG_STATE_ARMED = 1 << 6
A6_RES_FLAG_WBI_DROPPED = 1 << 7
A6_RES_FLAG_REMNT_RO_EBUSY = 1 << 8
A6_RES_FLAG_ALL_FILES_VERIFIED = 1 << 9
A6_RES_FLAG_FORWARD_ARD_INSTALLED = 1 << 10

A6_TEMP_ALLOWLIST: frozenset[str] = frozenset({
    "libJit.so",
    "a7c2_a6.req",
    "a7c2_a6.afd",
    "a7c2_a6.fard",
    "a7c2_a6.ard",
    "a7c2_a6.tmp",
    "a7c2_a6.res",
})


def _normalize_nonce(nonce: bytes | str) -> bytes:
    b = nonce.encode("ascii") if isinstance(nonce, str) else bytes(nonce)
    if len(b) != A6_NONCE_SIZE:
        raise ValueError(f"nonce must be {A6_NONCE_SIZE} bytes, got {len(b)}")
    return b


def _normalize_sha256(val: str | bytes | None) -> bytes:
    if val is None:
        return b"\x00" * 32
    if isinstance(val, str):
        s = val.strip()
        if not s or s == "-":
            return b"\x00" * 32
        if len(s) != 64:
            raise ValueError(f"SHA-256 hex string must be 64 chars, got {len(s)}")
        return bytes.fromhex(s)
    b = bytes(val)
    if len(b) == 32:
        return b
    if len(b) == 64:
        return bytes.fromhex(b.decode("ascii"))
    raise ValueError(f"Unsupported SHA-256 length: {len(b)}")


def _normalize_fixed8(val: bytes | str) -> bytes:
    raw = val.encode("ascii", errors="replace") if isinstance(val, str) else bytes(val)
    return raw[:8].ljust(8, b"\x00")


@dataclass
class AfdInputSpec:
    target_path: str
    before_path: Path
    after_path: Path
    entry_flags: int = 0
    force_spans: tuple[tuple[int, int], ...] = ()


def pack_afd(specs: list[AfdInputSpec], out_path: Path, flags: int = 0) -> dict:
    """Pack a forward surgical delta bundle (before -> after) in AFD1 format."""
    if not (1 <= len(specs) <= A6_MAX_FILES):
        raise ValueError(f"AFD1 supports 1..{A6_MAX_FILES} files, got {len(specs)}")

    payload = bytearray()
    summary_files = []
    seen: set[str] = set()
    for sp in specs:
        t_bytes = at.validate_target_path(sp.target_path)
        eflags = sp.entry_flags | (at.ARD_ENTRY_ON_USR if sp.target_path.startswith("/usr/") else 0)
        if sp.target_path in at.PRE_LINUX_REBOOT_TARGETS:
            eflags |= at.ARD_ENTRY_REQUIRES_REBOOT
        at.validate_delta_entry(sp.target_path, eflags, seen)
        (after_size, after_sha), (before_size, before_sha), chunks = at.diff_endpoints(
            sp.after_path, sp.before_path, force_spans=sp.force_spans,
        )
        if len(chunks) > 65535:
            raise ValueError(f"Too many chunks for {sp.target_path}")

        payload.extend(
            STRUCT_AFD_FILE.pack(
                len(t_bytes),
                len(chunks),
                eflags,
                before_size,
                after_size,
                before_sha,
                after_sha,
            )
        )
        payload.extend(at.pad4_bytes(t_bytes + b"\x00"))
        for c_off, c_data in chunks:
            payload.extend(STRUCT_AFD_CHUNK.pack(c_off, len(c_data), 0))
            payload.extend(at.pad4_bytes(c_data))
        if STRUCT_AFD_HDR.size + len(payload) > A6_AFD_MAX_BYTES:
            raise ValueError("AFD1 bundle exceeds its size limit")

        summary_files.append({
            "target_path": sp.target_path,
            "entry_flags": eflags,
            "expected_before_size": before_size,
            "target_after_size": after_size,
            "expected_before_sha256": before_sha.hex(),
            "expected_after_sha256": after_sha.hex(),
            "chunk_count": len(chunks),
            "chunk_bytes": sum(len(d) for _, d in chunks),
        })

    total_bytes = STRUCT_AFD_HDR.size + len(payload)
    if total_bytes > A6_AFD_MAX_BYTES:
        raise ValueError(f"AFD1 bundle {total_bytes} exceeds cap {A6_AFD_MAX_BYTES}")
    payload_crc = zlib.crc32(payload) & 0xFFFFFFFF
    hdr = STRUCT_AFD_HDR.pack(A6_AFD_MAGIC, A6_ABI_VERSION, flags, len(specs), total_bytes, 0, 0, payload_crc)
    raw = hdr + bytes(payload)
    parse_afd(raw)
    at.write_bundle_file(out_path, raw, [path for spec in specs for path in (spec.before_path, spec.after_path)])
    return {"total_bytes": total_bytes, "payload_crc32": f"0x{payload_crc:08x}", "files": summary_files}


def parse_afd(data: bytes) -> dict:
    flags, fcnt = at.parse_bundle_header(data, A6_AFD_MAGIC, A6_AFD_MAX_BYTES, "AFD1")
    pos = STRUCT_AFD_HDR.size
    files = []
    seen: set[str] = set()
    for _ in range(fcnt):
        plen, ccnt, eflags, bef_sz, aft_sz, bef_sha, aft_sha = at.read_bundle_fields(data, pos, STRUCT_AFD_FILE)
        pos += STRUCT_AFD_FILE.size
        tpath, pos = at.parse_bundle_path(data, pos, plen)
        at.validate_delta_entry(tpath, eflags, seen, bef_sz, aft_sz)
        chunks, pos = at.parse_delta_chunks(data, pos, ccnt, aft_sz)
        files.append({
            "target_path": tpath,
            "entry_flags": eflags,
            "expected_before_size": bef_sz,
            "target_after_size": aft_sz,
            "expected_before_sha256": bef_sha,
            "expected_after_sha256": aft_sha,
            "chunks": chunks,
        })
    if pos != len(data):
        raise ValueError("Trailing bytes in AFD1")
    return {"flags": flags, "files": files, "total_bytes": len(data)}


def apply_afd_host(afd_path: Path, root_dir: Path, *, allow_already_applied: bool = False) -> list[dict]:
    """Apply AFD1 candidates to an existing, exclusive scratch tree."""
    parsed = parse_afd(at.read_bundle_file(afd_path, A6_AFD_MAX_BYTES))
    return at.apply_host_deltas(parsed["files"], root_dir, forward=True,
                                allow_already_applied=allow_already_applied)


def pack_a6_request(
    *,
    op: int,
    flags: int = 0,
    nonce: bytes | str,
    expected_stock_bootin_sha256: str | bytes,
    expected_shim_sha256: str | bytes,
    armed_state_payload: bytes,
    ard_size: int,
    ard_sha256: str | bytes,
    afd_size: int,
    afd_sha256: str | bytes,
) -> bytes:
    return _pack_a6_request(
        False, op, flags, nonce, expected_stock_bootin_sha256, expected_shim_sha256,
        armed_state_payload, ard_size, ard_sha256, afd_size, afd_sha256,
    )


def pack_a6_request_v2(
    *,
    op: int,
    flags: int = 0,
    nonce: bytes | str,
    expected_stock_bootin_sha256: str | bytes,
    expected_shim_sha256: str | bytes,
    armed_state_payload: bytes,
    ard_size: int,
    ard_sha256: str | bytes,
    afd_size: int,
    afd_sha256: str | bytes,
) -> bytes:
    return _pack_a6_request(
        True, op, flags, nonce, expected_stock_bootin_sha256, expected_shim_sha256,
        armed_state_payload, ard_size, ard_sha256, afd_size, afd_sha256,
    )


def _pack_a6_request(
    v2, op, flags, nonce, expected_stock_bootin_sha256, expected_shim_sha256,
    armed_state_payload, ard_size, ard_sha256, afd_size, afd_sha256,
) -> bytes:
    wire = STRUCT_A6_REQ_V2 if v2 else STRUCT_A6_REQ
    state_size = 68 if v2 else 64
    if op not in A6_OP_NAMES:
        raise ValueError(f"Unsupported A6 op: {op}")
    state_b = bytes(armed_state_payload)
    if len(state_b) != state_size:
        raise ValueError(f"armed_state_payload must be {state_size} bytes, got {len(state_b)}")
    prelim = wire.pack(
        A6_REQ_V2_MAGIC if v2 else A6_REQ_MAGIC,
        A6_ABI_VERSION_V2 if v2 else A6_ABI_VERSION,
        int(op),
        int(flags),
        _normalize_nonce(nonce),
        _normalize_sha256(expected_stock_bootin_sha256),
        _normalize_sha256(expected_shim_sha256),
        state_b,
        int(ard_size),
        _normalize_sha256(ard_sha256),
        int(afd_size),
        _normalize_sha256(afd_sha256),
        0,
    )
    crc = zlib.crc32(prelim[:-4]) & 0xFFFFFFFF
    return prelim[:-4] + struct.pack("<I", crc)


def unpack_a6_request(raw: bytes) -> dict:
    return _unpack_a6_request(raw, STRUCT_A6_REQ, A6_REQ_MAGIC, A6_ABI_VERSION)


def unpack_a6_request_v2(raw: bytes) -> dict:
    return _unpack_a6_request(raw, STRUCT_A6_REQ_V2, A6_REQ_V2_MAGIC, A6_ABI_VERSION_V2)


def _unpack_a6_request(raw: bytes, wire: struct.Struct, expected_magic: bytes, expected_version: int) -> dict:
    if len(raw) != wire.size:
        raise ValueError(f"A6WorkerRequest must be {wire.size} bytes, got {len(raw)}")
    magic, ver, op, flags, nonce_b, stock_sha, shim_sha, state_b, ard_sz, ard_sha, afd_sz, afd_sha, crc = (
        wire.unpack(raw)
    )
    if magic != expected_magic or ver != expected_version:
        raise ValueError(f"Invalid A6WorkerRequest header: {magic!r} v{ver}")
    calc_crc = zlib.crc32(raw[:-4]) & 0xFFFFFFFF
    if calc_crc != crc:
        raise ValueError(f"A6WorkerRequest CRC mismatch: 0x{calc_crc:08x} != 0x{crc:08x}")
    return {
        "magic": magic.decode("ascii"),
        "version": ver,
        "op": op,
        "op_name": A6_OP_NAMES.get(op, f"UNKNOWN_{op}"),
        "flags": flags,
        "nonce": nonce_b,
        "expected_stock_bootin_sha256": stock_sha.hex(),
        "expected_shim_sha256": shim_sha.hex(),
        "armed_state_payload": state_b,
        "ard_size": ard_sz,
        "ard_sha256": ard_sha.hex(),
        "afd_size": afd_sz,
        "afd_sha256": afd_sha.hex(),
        "crc32": crc,
    }


def pack_a6_result(
    *,
    op: int = A6_OP_PRECHECK,
    status_rc: int = 0,
    step_failed: int = 0,
    failed_file_index: int = -1,
    unlink_rc: int = 0,
    parent_pid: int = 0,
    child_pid: int = 0,
    euid: int = 0,
    flags: int = 0,
    nonce: bytes | str = b"\x00" * 16,
    usr_free_bytes: int = 0,
    setting_free_bytes: int = 0,
    files_total: int = 0,
    files_applied: int = 0,
    files_already_applied: int = 0,
    files_verified: int = 0,
    remount_ro_errno: int = 0,
    wbi_drop_errno: int = 0,
    wbi_mode_errno: int = 0,
    bootin_sha256: str | bytes = b"\x00" * 32,
    bootin_real_sha256: str | bytes = b"\x00" * 32,
    rollback_ard_sha256: str | bytes = b"\x00" * 32,
    wbi_mode_before: bytes | str = b"",
    wbi_mode_after: bytes | str = b"",
) -> bytes:
    prelim = STRUCT_A6_RES.pack(
        A6_RES_MAGIC,
        A6_ABI_VERSION,
        int(op),
        int(status_rc),
        int(step_failed),
        int(failed_file_index),
        int(unlink_rc),
        int(parent_pid),
        int(child_pid),
        int(euid),
        int(flags),
        _normalize_nonce(nonce),
        int(usr_free_bytes),
        int(setting_free_bytes),
        int(files_total),
        int(files_applied),
        int(files_already_applied),
        int(files_verified),
        int(remount_ro_errno),
        int(wbi_drop_errno),
        int(wbi_mode_errno),
        _normalize_sha256(bootin_sha256),
        _normalize_sha256(bootin_real_sha256),
        _normalize_sha256(rollback_ard_sha256),
        _normalize_fixed8(wbi_mode_before),
        _normalize_fixed8(wbi_mode_after),
        0,
    )
    crc = zlib.crc32(prelim[:224]) & 0xFFFFFFFF
    return prelim[:224] + struct.pack("<I", crc)


def parse_a6_result(raw: bytes, expected_nonce: bytes | str | None = None) -> dict:
    if len(raw) != A6_RES_SIZE:
        raise ValueError(f"A6WorkerResult must be {A6_RES_SIZE} bytes, got {len(raw)}")
    (
        magic, ver, op, status_rc, step_failed, failed_file_index, unlink_rc,
        parent_pid, child_pid, euid, flags, nonce_b,
        usr_free, setting_free,
        files_total, files_applied, files_already_applied, files_verified,
        remount_ro_errno, wbi_drop_errno, wbi_mode_errno,
        bootin_sha, bootin_real_sha, rollback_ard_sha,
        wbi_before, wbi_after, crc,
    ) = STRUCT_A6_RES.unpack(raw)
    if magic != A6_RES_MAGIC or ver not in (A6_ABI_VERSION, A6_ABI_VERSION_V2):
        raise ValueError(f"Invalid A6WorkerResult header: {magic!r} v{ver}")
    calc_crc = zlib.crc32(raw[:224]) & 0xFFFFFFFF
    if calc_crc != crc:
        raise ValueError(f"A6WorkerResult CRC mismatch: 0x{calc_crc:08x} != 0x{crc:08x}")
    if expected_nonce is not None and nonce_b != _normalize_nonce(expected_nonce):
        raise ValueError(f"A6WorkerResult nonce mismatch")
    return {
        "magic": magic.decode("ascii"),
        "version": ver,
        "op": op,
        "op_name": A6_OP_NAMES.get(op, f"UNKNOWN_{op}"),
        "status_rc": status_rc,
        "step_failed": step_failed,
        "failed_file_index": failed_file_index,
        "unlink_rc": unlink_rc,
        "parent_pid": parent_pid,
        "child_pid": child_pid,
        "euid": euid,
        "flags": flags,
        "nonce": nonce_b,
        "usr_free_bytes": usr_free,
        "setting_free_bytes": setting_free,
        "files_total": files_total,
        "files_applied": files_applied,
        "files_already_applied": files_already_applied,
        "files_verified": files_verified,
        "remount_ro_errno": remount_ro_errno,
        "wbi_drop_errno": wbi_drop_errno,
        "wbi_mode_errno": wbi_mode_errno,
        "bootin_sha256": bootin_sha.hex(),
        "bootin_real_sha256": bootin_real_sha.hex(),
        "rollback_ard_sha256": rollback_ard_sha.hex(),
        "wbi_mode_before": wbi_before.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
        "wbi_mode_after": wbi_after.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
        "crc32": crc,
    }
