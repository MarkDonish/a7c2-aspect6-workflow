#!/usr/bin/env python3
"""Milestone 3 Guard Worker v1/v2 request codec and shared result renderer."""
from __future__ import annotations

import struct
import zlib

M3_REQ_MAGIC = b"A7M3Q001"
M3_REQ_V2_MAGIC = b"A7M3Q002"
M3_RES_MAGIC = b"A7M3R001"
M3_ABI_VERSION = 1
M3_ABI_VERSION_V2 = 2
M3_NONCE_SIZE = 16
M3_REQ_SIZE = 276
M3_REQ_V2_SIZE = 280
M3_RES_SIZE = 204

M3_REQ_STRUCT = struct.Struct("<8sIII16s32s32s64sI32sI32sI32sI")
M3_REQ_V2_STRUCT = struct.Struct("<8sIII16s32s32s68sI32sI32sI32sI")
M3_RES_STRUCT = struct.Struct("<8sIIiiqiiII16sQQII32s32s32s8s8sI")

assert M3_REQ_STRUCT.size == M3_REQ_SIZE
assert M3_REQ_V2_STRUCT.size == M3_REQ_V2_SIZE
assert M3_RES_STRUCT.size == M3_RES_SIZE

M3_OP_STATUS_VERIFY = 0
M3_OP_INSTALL_GUARD = 1
M3_OP_ARM_HARMLESS_DRILL = 2
M3_OP_UNINSTALL_GUARD = 3

M3_OP_NAMES: dict[int, str] = {
    M3_OP_STATUS_VERIFY: "M3_OP_STATUS_VERIFY",
    M3_OP_INSTALL_GUARD: "M3_OP_INSTALL_GUARD",
    M3_OP_ARM_HARMLESS_DRILL: "M3_OP_ARM_HARMLESS_DRILL",
    M3_OP_UNINSTALL_GUARD: "M3_OP_UNINSTALL_GUARD",
}

M3_REQ_FLAG_WBI_DROP = 1 << 0

M3_RES_FLAG_PRELOAD_ABSENT = 1 << 0
M3_RES_FLAG_JBUSY_ABSENT = 1 << 1
M3_RES_FLAG_USR_RO_VERIFIED = 1 << 2
M3_RES_FLAG_WBI_DROPPED = 1 << 3
M3_RES_FLAG_BOOTIN_REAL_PRESENT = 1 << 4
M3_RES_FLAG_GUARD_STATE_PRESENT = 1 << 5
M3_RES_FLAG_DRILL_TARGET_PRESENT = 1 << 6

M3_TEMP_ALLOWLIST: frozenset[str] = frozenset({
    "libJit.so",
    "a7c2_m3.req",
    "a7c2_m3.shim",
    "a7c2_m3.ard",
    "a7c2_m3.drill",
    "a7c2_m3.tmp",
    "a7c2_m3.res",
})


def _normalize_nonce(nonce: bytes | str) -> bytes:
    if isinstance(nonce, str):
        nonce_bytes = nonce.encode("ascii")
    elif isinstance(nonce, (bytes, bytearray)):
        nonce_bytes = bytes(nonce)
    else:
        raise TypeError(f"nonce must be bytes or str, got {type(nonce).__name__}")
    if len(nonce_bytes) != M3_NONCE_SIZE:
        raise ValueError(f"nonce must be {M3_NONCE_SIZE} bytes, got {len(nonce_bytes)}")
    return nonce_bytes


def _normalize_sha256(val: str | bytes | None) -> bytes:
    if val is None:
        return b"\x00" * 32
    if isinstance(val, str):
        s = val.strip()
        if not s or s == "-":
            return b"\x00" * 32
        if len(s) != 64:
            raise ValueError(f"SHA-256 hex string must be 64 chars, got {len(s)}: {val!r}")
        return bytes.fromhex(s)
    if isinstance(val, (bytes, bytearray)):
        b = bytes(val)
        if len(b) == 32:
            return b
        if len(b) == 64:
            return bytes.fromhex(b.decode("ascii"))
        raise ValueError(f"SHA-256 bytes must be 32 raw bytes (or 64 hex bytes), got {len(b)}")
    raise TypeError(f"Unsupported SHA-256 value type: {type(val).__name__}")


def _normalize_fixed8(val: bytes | str) -> bytes:
    if isinstance(val, str):
        raw = val.encode("ascii", errors="replace")
    elif isinstance(val, (bytes, bytearray)):
        raw = bytes(val)
    else:
        raise TypeError(f"Expected bytes or str, got {type(val).__name__}")
    return raw[:8].ljust(8, b"\x00")


def pack_m3_request(
    *,
    op: int,
    flags: int = 0,
    nonce: bytes | str,
    expected_stock_bootin_sha256: str | bytes = b"\x00" * 32,
    expected_shim_sha256: str | bytes = b"\x00" * 32,
    state_payload: bytes = b"\x00" * 64,
    ard_size: int = 0,
    ard_sha256: str | bytes = b"\x00" * 32,
    drill_orig_size: int = 0,
    drill_orig_sha256: str | bytes = b"\x00" * 32,
    drill_mut_size: int = 0,
    drill_mut_sha256: str | bytes = b"\x00" * 32,
) -> bytes:
    return _pack_m3_request(
        False, op, flags, nonce, expected_stock_bootin_sha256, expected_shim_sha256,
        state_payload, ard_size, ard_sha256, drill_orig_size, drill_orig_sha256,
        drill_mut_size, drill_mut_sha256,
    )


def pack_m3_request_v2(
    *,
    op: int,
    flags: int = 0,
    nonce: bytes | str,
    expected_stock_bootin_sha256: str | bytes = b"\x00" * 32,
    expected_shim_sha256: str | bytes = b"\x00" * 32,
    state_payload: bytes = b"\x00" * 68,
    ard_size: int = 0,
    ard_sha256: str | bytes = b"\x00" * 32,
    drill_orig_size: int = 0,
    drill_orig_sha256: str | bytes = b"\x00" * 32,
    drill_mut_size: int = 0,
    drill_mut_sha256: str | bytes = b"\x00" * 32,
) -> bytes:
    return _pack_m3_request(
        True, op, flags, nonce, expected_stock_bootin_sha256, expected_shim_sha256,
        state_payload, ard_size, ard_sha256, drill_orig_size, drill_orig_sha256,
        drill_mut_size, drill_mut_sha256,
    )


def _pack_m3_request(
    v2, op, flags, nonce, expected_stock_bootin_sha256, expected_shim_sha256,
    state_payload, ard_size, ard_sha256, drill_orig_size, drill_orig_sha256,
    drill_mut_size, drill_mut_sha256,
) -> bytes:
    wire = M3_REQ_V2_STRUCT if v2 else M3_REQ_STRUCT
    state_size = 68 if v2 else 64
    if op not in M3_OP_NAMES:
        raise ValueError(f"Unsupported M3 operation: {op}")
    nonce_b = _normalize_nonce(nonce)
    stock_sha = _normalize_sha256(expected_stock_bootin_sha256)
    shim_sha = _normalize_sha256(expected_shim_sha256)
    ard_sha = _normalize_sha256(ard_sha256)
    d_orig_sha = _normalize_sha256(drill_orig_sha256)
    d_mut_sha = _normalize_sha256(drill_mut_sha256)

    state_b = bytes(state_payload)
    if len(state_b) != state_size:
        raise ValueError(f"state_payload must be {state_size} bytes, got {len(state_b)}")

    prelim = wire.pack(
        M3_REQ_V2_MAGIC if v2 else M3_REQ_MAGIC,
        M3_ABI_VERSION_V2 if v2 else M3_ABI_VERSION,
        int(op),
        int(flags),
        nonce_b,
        stock_sha,
        shim_sha,
        state_b,
        int(ard_size),
        ard_sha,
        int(drill_orig_size),
        d_orig_sha,
        int(drill_mut_size),
        d_mut_sha,
        0,
    )
    crc = zlib.crc32(prelim[:-4]) & 0xFFFFFFFF
    return prelim[:-4] + struct.pack("<I", crc)


def unpack_m3_request(raw: bytes) -> dict:
    return _unpack_m3_request(raw, M3_REQ_STRUCT, M3_REQ_MAGIC, M3_ABI_VERSION)


def unpack_m3_request_v2(raw: bytes) -> dict:
    return _unpack_m3_request(raw, M3_REQ_V2_STRUCT, M3_REQ_V2_MAGIC, M3_ABI_VERSION_V2)


def _unpack_m3_request(raw: bytes, wire: struct.Struct, expected_magic: bytes, expected_version: int) -> dict:
    if len(raw) != wire.size:
        raise ValueError(f"M3WorkerRequest must be {wire.size} bytes, got {len(raw)}")
    (
        magic,
        version,
        op,
        flags,
        nonce_b,
        stock_sha,
        shim_sha,
        state_b,
        ard_size,
        ard_sha,
        drill_orig_size,
        drill_orig_sha,
        drill_mut_size,
        drill_mut_sha,
        crc32,
    ) = wire.unpack(raw)

    if magic != expected_magic:
        raise ValueError(f"Bad request magic: {magic!r}, expected {expected_magic!r}")
    if version != expected_version:
        raise ValueError(f"Unsupported request version: {version}")
    calc_crc = zlib.crc32(raw[:-4]) & 0xFFFFFFFF
    if calc_crc != crc32:
        raise ValueError(f"Request CRC-32 mismatch: got 0x{calc_crc:08x}, expected 0x{crc32:08x}")

    return {
        "magic": magic.decode("ascii"),
        "version": version,
        "op": op,
        "op_name": M3_OP_NAMES.get(op, f"UNKNOWN_{op}"),
        "flags": flags,
        "nonce": nonce_b,
        "nonce_hex": nonce_b.hex(),
        "nonce_ascii": nonce_b.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
        "expected_stock_bootin_sha256": stock_sha.hex(),
        "expected_shim_sha256": shim_sha.hex(),
        "state_payload": state_b,
        "state_payload_hex": state_b.hex(),
        "ard_size": ard_size,
        "ard_sha256": ard_sha.hex(),
        "drill_orig_size": drill_orig_size,
        "drill_orig_sha256": drill_orig_sha.hex(),
        "drill_mut_size": drill_mut_size,
        "drill_mut_sha256": drill_mut_sha.hex(),
        "crc32": crc32,
    }


def pack_m3_result(
    *,
    op: int = M3_OP_STATUS_VERIFY,
    status_rc: int = 0,
    step_failed: int = 0,
    unlink_rc: int = 0,
    parent_pid: int = 100,
    child_pid: int = 101,
    euid: int = 0,
    flags: int = (
        M3_RES_FLAG_PRELOAD_ABSENT
        | M3_RES_FLAG_JBUSY_ABSENT
        | M3_RES_FLAG_USR_RO_VERIFIED
    ),
    nonce: bytes | str = b"0123456789abcdef",
    usr_free_bytes: int = 32 * 1024 * 1024,
    setting_free_bytes: int = 4 * 1024 * 1024,
    bootin_size: int = 0,
    bootin_real_size: int = 0,
    bootin_sha256: str | bytes = b"\x00" * 32,
    bootin_real_sha256: str | bytes = b"\x00" * 32,
    drill_target_sha256: str | bytes = b"\x00" * 32,
    wbi_mode_before: bytes | str = b"2",
    wbi_mode_after: bytes | str = b"0",
    magic: bytes = M3_RES_MAGIC,
    version: int = M3_ABI_VERSION,
    crc32_override: int | None = None,
) -> bytes:
    nonce_b = _normalize_nonce(nonce)
    b_sha = _normalize_sha256(bootin_sha256)
    br_sha = _normalize_sha256(bootin_real_sha256)
    dt_sha = _normalize_sha256(drill_target_sha256)
    wbi_b = _normalize_fixed8(wbi_mode_before)
    wbi_a = _normalize_fixed8(wbi_mode_after)

    prelim = M3_RES_STRUCT.pack(
        magic[:8].ljust(8, b"\x00"),
        int(version),
        int(op),
        int(status_rc),
        int(step_failed),
        int(unlink_rc),
        int(parent_pid),
        int(child_pid),
        int(euid),
        int(flags),
        nonce_b,
        int(usr_free_bytes),
        int(setting_free_bytes),
        int(bootin_size),
        int(bootin_real_size),
        b_sha,
        br_sha,
        dt_sha,
        wbi_b,
        wbi_a,
        0,
    )
    crc = (zlib.crc32(prelim[:200]) & 0xFFFFFFFF) if crc32_override is None else (int(crc32_override) & 0xFFFFFFFF)
    return prelim[:200] + struct.pack("<I", crc)


def parse_m3_result(raw: bytes, expected_nonce: bytes | str | None = None) -> dict:
    if len(raw) != M3_RES_SIZE:
        raise ValueError(f"M3WorkerResult must be {M3_RES_SIZE} bytes, got {len(raw)}")

    (
        magic,
        version,
        op,
        status_rc,
        step_failed,
        unlink_rc,
        parent_pid,
        child_pid,
        euid,
        flags,
        nonce_b,
        usr_free_bytes,
        setting_free_bytes,
        bootin_size,
        bootin_real_size,
        bootin_sha,
        bootin_real_sha,
        drill_target_sha,
        wbi_before_b,
        wbi_after_b,
        crc32,
    ) = M3_RES_STRUCT.unpack(raw)

    if magic != M3_RES_MAGIC:
        raise ValueError(f"Bad result magic: {magic!r}, expected {M3_RES_MAGIC!r}")
    if version not in (M3_ABI_VERSION, M3_ABI_VERSION_V2):
        raise ValueError(f"Unsupported result version: {version}")

    calc_crc = zlib.crc32(raw[:200]) & 0xFFFFFFFF
    if calc_crc != crc32:
        raise ValueError(f"Result CRC-32 mismatch: got 0x{calc_crc:08x}, expected 0x{crc32:08x}")

    exp_nonce_b: bytes | None = None
    if expected_nonce is not None:
        exp_nonce_b = _normalize_nonce(expected_nonce)
        if nonce_b != exp_nonce_b:
            raise ValueError(f"Nonce mismatch: result={nonce_b.hex()} expected={exp_nonce_b.hex()}")

    preload_absent = bool(flags & M3_RES_FLAG_PRELOAD_ABSENT)
    jbusy_absent = bool(flags & M3_RES_FLAG_JBUSY_ABSENT)
    usr_ro_verified = bool(flags & M3_RES_FLAG_USR_RO_VERIFIED)
    wbi_dropped = bool(flags & M3_RES_FLAG_WBI_DROPPED)
    bootin_real_present = bool(flags & M3_RES_FLAG_BOOTIN_REAL_PRESENT)
    guard_state_present = bool(flags & M3_RES_FLAG_GUARD_STATE_PRESENT)
    drill_target_present = bool(flags & M3_RES_FLAG_DRILL_TARGET_PRESENT)

    self_unlinked = unlink_rc == 0
    euid_zero = euid == 0
    detached_child = child_pid > 0 and parent_pid > 0 and child_pid != parent_pid
    nonce_verified = exp_nonce_b is None or nonce_b == exp_nonce_b
    status_ok = status_rc == 0 and step_failed == 0

    flag_bits = {
        "preload_absent": preload_absent,
        "jbusy_absent": jbusy_absent,
        "usr_ro_verified": usr_ro_verified,
        "wbi_dropped": wbi_dropped,
        "bootin_real_present": bootin_real_present,
        "guard_state_present": guard_state_present,
        "drill_target_present": drill_target_present,
    }
    safety_checks = {
        "self_unlinked": self_unlinked,
        "euid_zero": euid_zero,
        "detached_child": detached_child,
        "preload_absent": preload_absent,
        "jbusy_absent": jbusy_absent,
        "usr_ro_verified": usr_ro_verified,
        "nonce_verified": nonce_verified,
        "status_ok": status_ok,
    }

    wbi_before_str = wbi_before_b.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    wbi_after_str = wbi_after_b.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    nonce_ascii = nonce_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")

    return {
        "magic": magic.decode("ascii"),
        "version": version,
        "op": op,
        "op_name": M3_OP_NAMES.get(op, f"UNKNOWN_{op}"),
        "status_rc": status_rc,
        "step_failed": step_failed,
        "unlink_rc": unlink_rc,
        "parent_pid": parent_pid,
        "child_pid": child_pid,
        "euid": euid,
        "flags": flags,
        "nonce_hex": nonce_b.hex(),
        "nonce_ascii": nonce_ascii,
        "usr_free_bytes": usr_free_bytes,
        "setting_free_bytes": setting_free_bytes,
        "bootin_size": bootin_size,
        "bootin_real_size": bootin_real_size,
        "bootin_sha256": bootin_sha.hex(),
        "bootin_real_sha256": bootin_real_sha.hex(),
        "drill_target_sha256": drill_target_sha.hex(),
        "wbi_mode_before": wbi_before_str,
        "wbi_mode_after": wbi_after_str,
        "crc32": crc32,
        "preload_absent": preload_absent,
        "jbusy_absent": jbusy_absent,
        "usr_ro_verified": usr_ro_verified,
        "wbi_dropped": wbi_dropped,
        "bootin_real_present": bootin_real_present,
        "guard_state_present": guard_state_present,
        "drill_target_present": drill_target_present,
        "self_unlinked": self_unlinked,
        "euid_zero": euid_zero,
        "detached_child": detached_child,
        "nonce_verified": nonce_verified,
        "status_ok": status_ok,
        "flag_bits": flag_bits,
        "safety_checks": safety_checks,
    }


def render_m3_result_markdown(parsed: dict) -> str:
    lines: list[str] = [
        "# Milestone 3 Guard Worker Result Report",
        "",
        "## Execution Summary",
        f"- **Magic / Version**: `{parsed['magic']}` v{parsed['version']} (CRC-32 `0x{parsed['crc32']:08x}`)",
        f"- **Operation**: `{parsed['op_name']}` (`op={parsed['op']}`)",
        f"- **Status**: `status_rc={parsed['status_rc']}`, `step_failed={parsed['step_failed']}`",
        f"- **Nonce**: `{parsed['nonce_ascii']}` (`{parsed['nonce_hex']}`)",
        f"- **Process / Unlink**: `unlink_rc={parsed['unlink_rc']}`, `parent_pid={parsed['parent_pid']}`, `child_pid={parsed['child_pid']}`, `euid={parsed['euid']}`",
        f"- **Filesystem Free Space**: `/usr` = `{parsed['usr_free_bytes']}` B, `/setting` = `{parsed['setting_free_bytes']}` B",
        f"- **WBI Mode**: before=`{parsed['wbi_mode_before']}` -> after=`{parsed['wbi_mode_after']}` (`wbi_dropped={parsed['wbi_dropped']}`)",
        "",
        "## Safety & State Flags",
        "| Flag / Check | Value |",
        "|---|---|",
        f"| `self_unlinked` | `{parsed['self_unlinked']}` |",
        f"| `preload_absent` | `{parsed['preload_absent']}` |",
        f"| `jbusy_absent` | `{parsed['jbusy_absent']}` |",
        f"| `usr_ro_verified` | `{parsed['usr_ro_verified']}` |",
        f"| `wbi_dropped` | `{parsed['wbi_dropped']}` |",
        f"| `bootin_real_present` | `{parsed['bootin_real_present']}` |",
        f"| `guard_state_present` | `{parsed['guard_state_present']}` |",
        f"| `drill_target_present` | `{parsed['drill_target_present']}` |",
        "",
        "## On-Camera Artifact Digests",
        "| Artifact | Present / Size | SHA-256 |",
        "|---|---:|---|",
        f"| `/usr/bin/bootin.elf` | `{parsed['bootin_size']}` B | `{parsed['bootin_sha256']}` |",
        f"| `/usr/bin/bootin.real.elf` | `{parsed['bootin_real_size']}` B (`{parsed['bootin_real_present']}`) | `{parsed['bootin_real_sha256']}` |",
        f"| `/setting/a7c2_guard/drill_target.bin` | `{parsed['drill_target_present']}` | `{parsed['drill_target_sha256']}` |",
    ]
    return "\n".join(lines) + "\n"
