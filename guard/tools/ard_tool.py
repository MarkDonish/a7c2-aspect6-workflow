#!/usr/bin/env python3
"""Host-side GuardState, ARD1 (Reverse-Delta), and BMF1 (SD Bind-Mount) tool."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import secrets
import stat
import struct
import zlib

GUARD_STATE_MAGIC = b"A7GRD001"
ARD_FILE_MAGIC = b"A7ARD001"
BMF_FILE_MAGIC = b"A7BMF001"
ABI_VERSION = 1

MODE_DISABLED = 0
MODE_SD_BIND = 1
MODE_FLASH_DELTA = 2
MODE_ROLLED_BACK = 3
MODE_RESCUE_FORCE = 4
MODE_RECOVERY_REQUIRED = 5

FLAG_WBI_DROP = 1 << 0
FLAG_REBOOT_ON_ROLLBACK = 1 << 1
FLAG_SKIP_HEALTH_CHILD = 1 << 2
FLAG_PENDING_FORWARD = 1 << 3

EVENT_NONE = 0
EVENT_PASS_DISABLED = 1
EVENT_FAIL_OPEN = 2
EVENT_ARMED_SD_BIND = 3
EVENT_ARMED_FLASH = 4
EVENT_HEALTH_OK = 5
EVENT_SD_BIND_SKIPPED = 6
EVENT_ROLLED_BACK = 7
EVENT_ROLLBACK_FAILED = 8
EVENT_FASTBOOT_DOUBLE_CRASH = 9
EVENT_FASTBOOT_RETRY_EXCEEDED = 10
EVENT_FASTBOOT_RESCUE_TRIGGER = 11
EVENT_SD_BIND_FAIL_OPEN = 12

ARD_ENTRY_ON_USR = 1 << 0
ARD_ENTRY_REQUIRES_REBOOT = 1 << 1

SAFE_PREFIXES = ("/usr/", "/system/", "/cp/", "/setting/")
PRE_LINUX_REBOOT_TARGETS = frozenset({"/cp/cpapp-b.bin", "/system/av-cam.bin"})
ARD_MAX_BYTES = 4 * 1024 * 1024
BMF_MAX_BYTES = 1024 * 1024
_MAX_FILE_SIZE = (1 << 63) - 1
_POSIX_DIR_FD_SUPPORTED = (
    os.name != "nt"
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_NONBLOCK")
)
_DIR_FLAGS = (
    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if _POSIX_DIR_FD_SUPPORTED
    else os.O_RDONLY
)
_REGULAR_FLAGS = (
    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if _POSIX_DIR_FD_SUPPORTED
    else (os.O_RDONLY | getattr(os, "O_BINARY", 0))
)


def default_entry_flags(target_path: str) -> int:
    """Return conservative ABI entry flags inferred from target partition/lifetime."""
    eflags = 0
    if target_path.startswith("/usr/"):
        eflags |= ARD_ENTRY_ON_USR
    if target_path in PRE_LINUX_REBOOT_TARGETS:
        eflags |= ARD_ENTRY_REQUIRES_REBOOT
    return eflags

STRUCT_STATE = struct.Struct("<8sIIIIIIIIiIIIII")
STRUCT_ARD_HDR = struct.Struct("<8sHHIIIII")
STRUCT_ARD_FILE = struct.Struct("<HHIQ32s")
STRUCT_ARD_CHUNK = struct.Struct("<QII")
STRUCT_BMF_HDR = struct.Struct("<8sHHIIIII")
STRUCT_BMF_ENTRY = struct.Struct("<HHI32s")

assert STRUCT_STATE.size == 64
assert STRUCT_ARD_HDR.size == 32
assert STRUCT_ARD_FILE.size == 48
assert STRUCT_ARD_CHUNK.size == 16
assert STRUCT_BMF_HDR.size == 32
assert STRUCT_BMF_ENTRY.size == 40


def align4(n: int) -> int:
    return (n + 3) & ~3


def pad4_bytes(b: bytes) -> bytes:
    rem = len(b) & 3
    return b if rem == 0 else b + b"\x00" * (4 - rem)


def sha256_file(path: Path) -> bytes:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").digest()


def validate_target_path(target_path: str) -> bytes:
    if not any(target_path.startswith(p) for p in SAFE_PREFIXES):
        raise ValueError(f"Target path outside allowed prefixes: {target_path!r}")
    return b"/" + _path_bytes(target_path[1:], 254)


def validate_sd_rel_path(rel_path: str) -> bytes:
    return _path_bytes(rel_path, 255)


def _path_bytes(path: str, max_bytes: int) -> bytes:
    raw = path.encode("utf-8")
    if (len(raw) > max_bytes or any(part in ("", ".", "..") for part in path.split("/"))
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in path)):
        raise ValueError(f"Noncanonical bundle path: {path!r}")
    return raw


def parse_bundle_header(data: bytes, magic: bytes, max_bytes: int, kind: str) -> tuple[int, int]:
    if len(data) < STRUCT_ARD_HDR.size:
        raise ValueError(f"Truncated {kind} header")
    ident, version, flags, count, size, reserved0, reserved1, crc = STRUCT_ARD_HDR.unpack_from(data)
    if ident != magic or version != ABI_VERSION:
        raise ValueError(f"Invalid {kind} magic/version")
    if not 1 <= count <= 128 or size != len(data) or size > max_bytes:
        raise ValueError(f"Invalid {kind} size or entry count")
    if flags or reserved0 or reserved1:
        raise ValueError(f"Unsupported {kind} header fields")
    if zlib.crc32(memoryview(data)[STRUCT_ARD_HDR.size:]) != crc:
        raise ValueError(f"{kind} CRC mismatch")
    return flags, count


def read_bundle_fields(data: bytes, offset: int, layout: struct.Struct) -> tuple:
    if layout.size > len(data) - offset:
        raise ValueError("Truncated bundle entry")
    return layout.unpack_from(data, offset)


def parse_bundle_path(data: bytes, pos: int, size: int, *, relative: bool = False) -> tuple[str, int]:
    end = pos + align4(size + 1)
    if not 1 <= size <= 255 or end > len(data) or any(data[pos + size:end]):
        raise ValueError("Invalid bundle path framing")
    path = data[pos:pos + size].decode("utf-8")
    (validate_sd_rel_path if relative else validate_target_path)(path)
    return path, end


def validate_delta_entry(target: str, flags: int, seen: set[str], *sizes: int) -> None:
    if target in seen:
        raise ValueError(f"Duplicate bundle target: {target}")
    if flags & ~(ARD_ENTRY_ON_USR | ARD_ENTRY_REQUIRES_REBOOT):
        raise ValueError(f"Unknown entry flags on {target}")
    if flags & ARD_ENTRY_ON_USR and not target.startswith("/usr/"):
        raise ValueError(f"Inconsistent mount flag on {target}")
    if any(not 0 <= size <= _MAX_FILE_SIZE for size in sizes):
        raise ValueError(f"Invalid endpoint size on {target}")
    seen.add(target)


def parse_delta_chunks(data: bytes, pos: int, count: int, size: int) -> tuple[list, int]:
    chunks = []
    previous_end = 0
    for _ in range(count):
        offset, length, reserved = read_bundle_fields(data, pos, STRUCT_ARD_CHUNK)
        pos += STRUCT_ARD_CHUNK.size
        padded_end = pos + align4(length)
        if (reserved or offset < previous_end or not length or length > size - offset
                or padded_end > len(data) or any(data[pos + length:padded_end])):
            raise ValueError("Invalid bundle chunk bounds, order, or padding")
        chunks.append((offset, data[pos:pos + length]))
        previous_end = offset + length
        pos = padded_end
    return chunks, pos


@dataclass
class GuardState:
    mode: int = MODE_DISABLED
    boot_pending: int = 0
    rollback_attempts: int = 0
    max_rollback_retry: int = 2
    flags: int = FLAG_WBI_DROP
    health_delay_sec: int = 25
    last_event: int = 0
    last_errno: int = 0
    boot_count: int = 0
    reserved: tuple[int, int, int] = (0, 0, 0)
    version: int = ABI_VERSION

    def to_bytes(self) -> bytes:
        head = struct.pack(
            "<8sIIIIIIIIiIIII",
            GUARD_STATE_MAGIC,
            self.version,
            self.mode,
            self.boot_pending,
            self.rollback_attempts,
            self.max_rollback_retry,
            self.flags,
            self.health_delay_sec,
            self.last_event,
            self.last_errno,
            self.boot_count,
            self.reserved[0],
            self.reserved[1],
            self.reserved[2],
        )
        crc = zlib.crc32(head) & 0xFFFFFFFF
        return head + struct.pack("<I", crc)

    @classmethod
    def from_bytes(cls, data: bytes) -> "GuardState":
        if len(data) != 64:
            raise ValueError(f"GuardState must be 64 bytes, got {len(data)}")
        unpacked = STRUCT_STATE.unpack(data)
        magic, ver, mode, pending, rb_att, max_rb, flags, h_sec, ev, err, bcnt, r0, r1, r2, crc = unpacked
        if magic != GUARD_STATE_MAGIC or ver != ABI_VERSION:
            raise ValueError(f"Invalid GuardState magic/version: {magic!r} v{ver}")
        calc = zlib.crc32(data[:60]) & 0xFFFFFFFF
        if calc != crc:
            raise ValueError(f"GuardState CRC mismatch: expected 0x{crc:08x}, got 0x{calc:08x}")
        return cls(
            version=ver,
            mode=mode,
            boot_pending=pending,
            rollback_attempts=rb_att,
            max_rollback_retry=max_rb,
            flags=flags,
            health_delay_sec=h_sec,
            last_event=ev,
            last_errno=err,
            boot_count=bcnt,
            reserved=(r0, r1, r2),
        )


def diff_chunks(
    orig_path: Path,
    mod_path: Path,
    gap_merge: int = 64,
    blk_size: int = 1024 * 1024,
    *,
    force_spans: tuple[tuple[int, int], ...] = (),
) -> tuple[int, bytes, list[tuple[int, bytes]]]:
    (size, sha), _, chunks = diff_endpoints(orig_path, mod_path, gap_merge, blk_size, force_spans=force_spans)
    return size, sha, chunks


def diff_endpoints(
    orig_path: Path,
    mod_path: Path,
    gap_merge: int = 64,
    blk_size: int = 1024 * 1024,
    *,
    force_spans: tuple[tuple[int, int], ...] = (),
) -> tuple[tuple[int, bytes], tuple[int, bytes], list[tuple[int, bytes]]]:
    if gap_merge < 0 or blk_size <= 0:
        raise ValueError("Invalid diff block size or gap merge interval")
    orig_hash, mod_hash = hashlib.sha256(), hashlib.sha256()
    intervals: list[tuple[int, int]] = []
    chunks: list[tuple[int, bytes]] = []
    with orig_path.open("rb") as fo, mod_path.open("rb") as fm:
        orig_info, mod_info = os.fstat(fo.fileno()), os.fstat(fm.fileno())
        if not stat.S_ISREG(orig_info.st_mode) or not stat.S_ISREG(mod_info.st_mode):
            raise ValueError("Delta endpoints must be regular files")
        orig_size, mod_size = orig_info.st_size, mod_info.st_size
        common = min(orig_size, mod_size)
        off = 0
        while off < common:
            take = min(blk_size, common - off)
            ob = fo.read(take)
            mb = fm.read(take)
            if len(ob) != take or len(mb) != take:
                raise ValueError("Delta endpoints changed during comparison")
            orig_hash.update(ob)
            mod_hash.update(mb)
            if ob != mb:
                i = 0
                n = len(ob)
                while i < n:
                    if ob[i] == mb[i]:
                        i += 1
                        continue
                    start = i
                    last_diff = i
                    i += 1
                    while i < n:
                        if ob[i] != mb[i]:
                            last_diff = i
                            i += 1
                        elif i - last_diff <= gap_merge:
                            i += 1
                        else:
                            break
                    intervals.append((off + start, off + last_diff + 1))
            off += take

        for endpoint, info, digest in ((fo, orig_info, orig_hash), (fm, mod_info, mod_hash)):
            remaining = info.st_size - common
            while remaining:
                chunk = endpoint.read(min(blk_size, remaining))
                if not chunk:
                    raise ValueError("Delta endpoint changed while reading its tail")
                digest.update(chunk)
                remaining -= len(chunk)
        if orig_size > common:
            intervals.append((common, orig_size))

        for f_off, f_len in force_spans:
            if f_off < 0 or f_len <= 0 or f_off + f_len > orig_size:
                raise ValueError(f"force_span ({f_off}, {f_len}) out of orig_size={orig_size}")
            intervals.append((f_off, f_off + f_len))

        merged_ranges: list[list[int]] = []
        for start, end in sorted(intervals):
            if merged_ranges and start <= merged_ranges[-1][1] + gap_merge:
                merged_ranges[-1][1] = max(end, merged_ranges[-1][1])
            else:
                merged_ranges.append([start, end])

        for start, end in merged_ranges:
            pos = start
            while pos < end:
                take = min(2 * blk_size, end - pos)
                fo.seek(pos)
                data = fo.read(take)
                if len(data) != take:
                    raise EOFError(f"Short read from {orig_path} at {pos}")
                chunks.append((pos, data))
                pos += take
        for endpoint, info, path in ((fo, orig_info, orig_path), (fm, mod_info, mod_path)):
            if _snapshot(info) != _snapshot(os.fstat(endpoint.fileno())) or _snapshot(info) != _snapshot(path.stat()):
                raise ValueError(f"Delta endpoint changed during comparison: {path}")

    return (orig_size, orig_hash.digest()), (mod_size, mod_hash.digest()), chunks


@dataclass
class ArdInputSpec:
    target_path: str
    orig_path: Path
    mod_path: Path
    entry_flags: int = 0
    force_spans: tuple[tuple[int, int], ...] = ()


def pack_ard(
    specs: list[ArdInputSpec],
    out_path: Path,
    flags: int = 0,
    *,
    auto_reboot_pre_linux: bool = False,
) -> dict:
    if not (1 <= len(specs) <= 128):
        raise ValueError(f"ARD1 supports 1..128 files, got {len(specs)}")

    payload = bytearray()
    summary_files = []
    seen: set[str] = set()
    for sp in specs:
        t_bytes = validate_target_path(sp.target_path)
        eflags = sp.entry_flags
        if sp.target_path.startswith("/usr/"):
            eflags |= ARD_ENTRY_ON_USR
        if auto_reboot_pre_linux and sp.target_path in PRE_LINUX_REBOOT_TARGETS:
            eflags |= ARD_ENTRY_REQUIRES_REBOOT
        validate_delta_entry(sp.target_path, eflags, seen)
        orig_size, orig_sha, chunks = diff_chunks(sp.orig_path, sp.mod_path, force_spans=sp.force_spans)
        if len(chunks) > 65535:
            raise ValueError(f"Too many chunks for {sp.target_path}")

        payload.extend(STRUCT_ARD_FILE.pack(len(t_bytes), len(chunks), eflags, orig_size, orig_sha))
        payload.extend(pad4_bytes(t_bytes + b"\x00"))
        for c_off, c_data in chunks:
            payload.extend(STRUCT_ARD_CHUNK.pack(c_off, len(c_data), 0))
            payload.extend(pad4_bytes(c_data))
        if STRUCT_ARD_HDR.size + len(payload) > ARD_MAX_BYTES:
            raise ValueError("ARD1 bundle exceeds its size limit")

        summary_files.append({
            "target_path": sp.target_path,
            "entry_flags": eflags,
            "orig_size": orig_size,
            "orig_sha256": orig_sha.hex(),
            "chunk_count": len(chunks),
            "chunk_bytes": sum(len(d) for _, d in chunks),
        })

    total_bytes = STRUCT_ARD_HDR.size + len(payload)
    payload_crc = zlib.crc32(payload) & 0xFFFFFFFF
    hdr = STRUCT_ARD_HDR.pack(ARD_FILE_MAGIC, ABI_VERSION, flags, len(specs), total_bytes, 0, 0, payload_crc)
    raw = hdr + bytes(payload)
    parse_ard(raw)
    write_bundle_file(out_path, raw, [path for spec in specs for path in (spec.orig_path, spec.mod_path)])
    return {"total_bytes": total_bytes, "payload_crc32": f"0x{payload_crc:08x}", "files": summary_files}


def parse_ard(data: bytes) -> dict:
    flags, fcnt = parse_bundle_header(data, ARD_FILE_MAGIC, ARD_MAX_BYTES, "ARD1")
    pos = STRUCT_ARD_HDR.size
    files = []
    seen: set[str] = set()
    for _ in range(fcnt):
        plen, ccnt, eflags, orig_sz, orig_sha = read_bundle_fields(data, pos, STRUCT_ARD_FILE)
        pos += STRUCT_ARD_FILE.size
        tpath, pos = parse_bundle_path(data, pos, plen)
        validate_delta_entry(tpath, eflags, seen, orig_sz)
        chunks, pos = parse_delta_chunks(data, pos, ccnt, orig_sz)
        files.append({
            "target_path": tpath,
            "entry_flags": eflags,
            "orig_size": orig_sz,
            "orig_sha256": orig_sha,
            "chunks": chunks,
        })
    if pos != len(data):
        raise ValueError("Trailing bytes in ARD1")
    return {"flags": flags, "files": files, "total_bytes": len(data)}


def _open_no_links(path, flags: int, *, dir_fd: int | None = None) -> int:
    try:
        return os.open(path, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"Unsafe bundle path component: {path}") from exc
        raise


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _snapshot(info: os.stat_result) -> tuple:
    return _identity(info), info.st_size, info.st_mode, info.st_mtime_ns, info.st_ctime_ns


def _reject_symlinks(path: Path, *, stop_at: Path | None = None) -> None:
    cur = path
    limit = stop_at.resolve() if stop_at is not None else None
    while True:
        if cur.is_symlink():
            raise ValueError(f"Unsafe bundle path component: {cur}")
        if limit is not None and cur == limit:
            break
        if cur.parent == cur:
            break
        cur = cur.parent


def read_bundle_file(path: Path, max_size: int) -> bytes:
    if not _POSIX_DIR_FD_SUPPORTED:
        _reject_symlinks(path)
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_size:
            raise ValueError(f"Invalid bundle file type or size: {path}")
        with path.open("rb") as source:
            raw = source.read(max_size + 1)
            if len(raw) != info.st_size or _snapshot(info) != _snapshot(os.fstat(source.fileno())):
                raise ValueError(f"Bundle changed while reading: {path}")
            return raw
    with os.fdopen(_open_no_links(path, _REGULAR_FLAGS), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_size:
            raise ValueError(f"Invalid bundle file type or size: {path}")
        raw = source.read(max_size + 1)
        if len(raw) != info.st_size or _snapshot(info) != _snapshot(os.fstat(source.fileno())):
            raise ValueError(f"Bundle changed while reading: {path}")
        return raw


def _unlink_temp(directory: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=directory)
    except FileNotFoundError:
        pass


def _write_bundle_file_portable(path: Path, raw: bytes, inputs: list[Path]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlinks(path)
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        existing = None
    if existing is not None and (
        not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1
        or existing.st_size > ARD_MAX_BYTES
        or any(path.resolve() == source.resolve() for source in inputs if source.exists())
    ):
        raise ValueError(f"Bundle output is not a suitable regular file: {path}")
    if existing is not None:
        with path.open("rb") as previous:
            previous_raw = previous.read(ARD_MAX_BYTES + 1)
            if (len(previous_raw) != existing.st_size or previous_raw[:10] != raw[:10]
                    or _snapshot(existing) != _snapshot(os.fstat(previous.fileno()))):
                raise ValueError(f"Refusing to overwrite a different file type: {path}")
    temporary = path.parent / (".bundle-" + secrets.token_hex(16))
    try:
        with temporary.open("xb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def write_bundle_file(path: Path, raw: bytes, inputs: list[Path]) -> None:
    if not _POSIX_DIR_FD_SUPPORTED:
        _write_bundle_file_portable(path, raw, inputs)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack:
        directory = _open_no_links(path.parent, _DIR_FLAGS)
        stack.callback(os.close, directory)
        try:
            existing = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None and (
            not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1
            or existing.st_size > ARD_MAX_BYTES
            or any(_identity(existing) == _identity(source.stat()) for source in inputs)
        ):
            raise ValueError(f"Bundle output is not a suitable regular file: {path}")
        previous_sha = None
        if existing is not None:
            with os.fdopen(_open_no_links(path.name, _REGULAR_FLAGS, dir_fd=directory), "rb") as previous:
                previous_raw = previous.read(ARD_MAX_BYTES + 1)
                if (len(previous_raw) != existing.st_size or previous_raw[:10] != raw[:10]
                        or _snapshot(existing) != _snapshot(os.fstat(previous.fileno()))):
                    raise ValueError(f"Refusing to overwrite a different file type: {path}")
                previous_sha = hashlib.sha256(previous_raw).digest()
        temporary = ".bundle-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
        stack.callback(_unlink_temp, directory, temporary)
        with os.fdopen(fd, "wb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        try:
            current = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            current = None
        if (existing is None) != (current is None) or (
            existing is not None and current is not None and _snapshot(existing) != _snapshot(current)
        ):
            raise ValueError(f"Bundle output changed before publishing: {path}")
        backup = None
        published = durable = False
        try:
            if existing is not None:
                name = ".bundle-previous-" + secrets.token_hex(16)
                os.link(path.name, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
                backup = name
                with os.fdopen(_open_no_links(backup, _REGULAR_FLAGS, dir_fd=directory), "rb") as saved:
                    info = os.fstat(saved.fileno())
                    if (_identity(info) != _identity(existing) or info.st_size != existing.st_size
                            or hashlib.file_digest(saved, "sha256").digest() != previous_sha):
                        raise ValueError(f"Could not verify previous bundle: {path}")
                    os.fsync(saved.fileno())
                os.fsync(directory)
            os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            published = True
            try:
                os.fsync(directory)
            except OSError as exc:
                recovery = (f"; previous bundle retained at {path.parent / backup}, SHA-256 {previous_sha.hex()}"
                            if backup is not None else "")
                raise RuntimeError(f"Bundle replaced, durability unknown: {path}{recovery}") from exc
            durable = True
        finally:
            if backup is not None and (not published or durable):
                _unlink_temp(directory, backup)


@dataclass
class _StagedTarget:
    directory: int
    name: str
    candidate: str
    before: os.stat_result
    backup: str | None = None
    replaced: bool = False


def _open_target_parent(root: int, subdirs: list[str], stack: ExitStack) -> int:
    directory = os.dup(root)
    try:
        for part in subdirs:
            child = _open_no_links(part, _DIR_FLAGS, dir_fd=directory)
            os.close(directory)
            directory = child
            if os.fstat(directory).st_dev != os.fstat(root).st_dev:
                raise ValueError(f"Mounted bundle target parent: {part}")
    except BaseException:
        os.close(directory)
        raise
    stack.callback(os.close, directory)
    return directory


def _copy_span(source, destination, remaining: int, label: str) -> None:
    while remaining:
        chunk = source.read(min(1024 * 1024, remaining))
        if not chunk:
            raise ValueError(f"Missing source bytes for endpoint: {label}")
        destination.write(chunk)
        remaining -= len(chunk)


def _stage_target(source, directory: int, name: str, info: os.stat_result,
                  entry: dict, endpoint: tuple[int, bytes], stack: ExitStack) -> _StagedTarget:
    size, sha = endpoint
    candidate = ".bundle-new-" + secrets.token_hex(16)
    fd = os.open(candidate, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    stack.callback(_unlink_temp, directory, candidate)
    with os.fdopen(fd, "w+b") as out:
        cursor = 0
        for offset, chunk in entry["chunks"]:
            if offset > cursor:
                source.seek(cursor)
                _copy_span(source, out, offset - cursor, entry["target_path"])
            out.write(chunk)
            cursor = offset + len(chunk)
        source.seek(cursor)
        _copy_span(source, out, size - cursor, entry["target_path"])
        out.flush()
        if os.fstat(out.fileno()).st_size != size:
            raise ValueError(f"Invalid delta endpoint size on {entry['target_path']}")
        out.seek(0)
        if hashlib.file_digest(out, "sha256").digest() != sha:
            raise ValueError(f"Invalid delta endpoint SHA-256 on {entry['target_path']}")
        if _snapshot(info) != _snapshot(os.fstat(source.fileno())):
            raise ValueError(f"Source changed while staging {entry['target_path']}")
        os.fchmod(out.fileno(), stat.S_IMODE(info.st_mode) & 0o777)
        os.fsync(out.fileno())
    return _StagedTarget(directory, name, candidate, info)


def _commit_targets(staged: list[_StagedTarget]) -> None:
    retain_backups = False
    try:
        for item in staged:
            current = os.stat(item.name, dir_fd=item.directory, follow_symlinks=False)
            if _snapshot(item.before) != _snapshot(current) or current.st_nlink != 1:
                raise ValueError(f"Target changed before publishing: {item.name}")
            name = ".bundle-old-" + secrets.token_hex(16)
            os.link(item.name, name, src_dir_fd=item.directory, dst_dir_fd=item.directory, follow_symlinks=False)
            item.backup = name
            if _identity(os.stat(name, dir_fd=item.directory, follow_symlinks=False)) != _identity(item.before):
                raise ValueError(f"Target changed during publishing: {item.name}")
        for item in staged:
            os.replace(item.candidate, item.name, src_dir_fd=item.directory, dst_dir_fd=item.directory)
            item.replaced = True
            os.fsync(item.directory)
    except BaseException:
        failed = []
        for item in reversed(staged):
            if item.replaced and item.backup is not None:
                try:
                    os.replace(item.backup, item.name, src_dir_fd=item.directory, dst_dir_fd=item.directory)
                    item.replaced = False
                    os.fsync(item.directory)
                except OSError:
                    failed.append(item.name)
        if failed:
            retain_backups = True
            raise RuntimeError(f"Scratch rollback incomplete for {failed}; retain scratch and backups")
        raise
    finally:
        if not retain_backups:
            for item in staged:
                if item.backup is not None:
                    _unlink_temp(item.directory, item.backup)


def _apply_host_deltas_portable(
    entries: list[dict], root_dir: Path, *,
    forward: bool = False, allow_already_applied: bool = False,
) -> list[dict]:
    root = root_dir.resolve()
    if root == root.anchor or str(root) == root.anchor:
        raise ValueError("Bundle apply requires a scratch directory")
    _reject_symlinks(root_dir)
    staged: list[tuple[Path, Path, Path | None, os.stat_result]] = []
    candidates: list[Path] = []
    results: list[dict] = []
    seen_paths: set[Path] = set()
    try:
        for entry in entries:
            target = entry["target_path"]
            parts = validate_target_path(target).decode()[1:].split("/")
            target_path = root.joinpath(*parts)
            _reject_symlinks(target_path, stop_at=root)
            resolved_target = target_path.resolve()
            if not resolved_target.is_relative_to(root) or resolved_target in seen_paths:
                raise ValueError(f"Unsafe or aliased scratch target: {target}")
            seen_paths.add(resolved_target)
            with target_path.open("rb") as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError(f"Unsafe or aliased scratch target: {target}")
                current = info.st_size, hashlib.file_digest(source, "sha256").digest()
                if _snapshot(info) != _snapshot(os.fstat(source.fileno())):
                    raise ValueError(f"Source changed while hashing {target}")
                endpoint = ((entry["target_after_size"], entry["expected_after_sha256"])
                            if forward else (entry["orig_size"], entry["orig_sha256"]))
                before = ((entry["expected_before_size"], entry["expected_before_sha256"])
                          if forward else current)
                if current == endpoint and (not forward or (allow_already_applied and current != before)):
                    status = "already_applied" if forward else "already_restored"
                    results.append({"target_path": target, "status": status})
                    continue
                if current != before:
                    raise ValueError(f"Precheck hash/size mismatch at {target}")
                size, sha = endpoint
                candidate = target_path.parent / (".bundle-new-" + secrets.token_hex(16))
                candidates.append(candidate)
                with candidate.open("w+b") as out:
                    cursor = 0
                    for offset, chunk in entry["chunks"]:
                        if offset > cursor:
                            source.seek(cursor)
                            _copy_span(source, out, offset - cursor, target)
                        out.write(chunk)
                        cursor = offset + len(chunk)
                    source.seek(cursor)
                    _copy_span(source, out, size - cursor, target)
                    out.flush()
                    if os.fstat(out.fileno()).st_size != size:
                        raise ValueError(f"Invalid delta endpoint size on {target}")
                    out.seek(0)
                    if hashlib.file_digest(out, "sha256").digest() != sha:
                        raise ValueError(f"Invalid delta endpoint SHA-256 on {target}")
                    os.fsync(out.fileno())
                staged.append((target_path, candidate, None, info))
                results.append({"target_path": target, "status": "applied" if forward else "restored"})
        replaced: list[tuple[Path, Path]] = []
        try:
            for target_path, candidate, _unused, info in staged:
                current = os.lstat(target_path)
                if _snapshot(info) != _snapshot(current):
                    raise ValueError(f"Target changed before publishing: {target_path.name}")
                backup = target_path.parent / (".bundle-old-" + secrets.token_hex(16))
                os.replace(target_path, backup)
                try:
                    os.replace(candidate, target_path)
                except BaseException:
                    os.replace(backup, target_path)
                    raise
                replaced.append((target_path, backup))
        except BaseException:
            for target_path, backup in reversed(replaced):
                os.replace(backup, target_path)
            raise
        for _target_path, backup in replaced:
            backup.unlink(missing_ok=True)
        return results
    finally:
        for candidate in candidates:
            candidate.unlink(missing_ok=True)


def apply_host_deltas(
    entries: list[dict], root_dir: Path, *,
    forward: bool = False, allow_already_applied: bool = False,
) -> list[dict]:
    """Apply verified candidates in an existing, exclusive scratch tree."""
    if not _POSIX_DIR_FD_SUPPORTED:
        return _apply_host_deltas_portable(
            entries, root_dir, forward=forward, allow_already_applied=allow_already_applied
        )
    staged = []
    results = []
    seen_inodes = set()
    with ExitStack() as stack:
        root = _open_no_links(root_dir, _DIR_FLAGS)
        stack.callback(os.close, root)
        if _identity(os.fstat(root)) == _identity(os.stat("/")):
            raise ValueError("Bundle apply requires a scratch directory")
        for entry in entries:
            target = entry["target_path"]
            parts = validate_target_path(target).decode()[1:].split("/")
            name = parts[-1]
            directory = _open_target_parent(root, parts[:-1], stack)
            with os.fdopen(_open_no_links(name, _REGULAR_FLAGS, dir_fd=directory), "rb") as source:
                info = os.fstat(source.fileno())
                identity = _identity(info)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or identity in seen_inodes or info.st_dev != os.fstat(root).st_dev):
                    raise ValueError(f"Unsafe or aliased scratch target: {target}")
                seen_inodes.add(identity)
                current = info.st_size, hashlib.file_digest(source, "sha256").digest()
                if _snapshot(info) != _snapshot(os.fstat(source.fileno())):
                    raise ValueError(f"Source changed while hashing {target}")
                endpoint = ((entry["target_after_size"], entry["expected_after_sha256"])
                            if forward else (entry["orig_size"], entry["orig_sha256"]))
                before = ((entry["expected_before_size"], entry["expected_before_sha256"])
                          if forward else current)
                if current == endpoint and (not forward or (allow_already_applied and current != before)):
                    status = "already_applied" if forward else "already_restored"
                    results.append({"target_path": target, "status": status})
                    continue
                if current != before:
                    raise ValueError(f"Precheck hash/size mismatch at {target}")
                staged.append(_stage_target(source, directory, name, info, entry, endpoint, stack))
                status = "applied" if forward else "restored"
                results.append({"target_path": target, "status": status, "sha256": endpoint[1].hex()})
        _commit_targets(staged)
    return results


def apply_ard_host(ard_path: Path, root_dir: Path) -> list[dict]:
    return apply_host_deltas(parse_ard(read_bundle_file(ard_path, ARD_MAX_BYTES))["files"], root_dir)


@dataclass
class BmfInputSpec:
    sd_rel_path: str
    target_path: str
    src_file: Path
    entry_flags: int = 0


def pack_bmf(specs: list[BmfInputSpec], out_path: Path, flags: int = 0) -> dict:
    if not (1 <= len(specs) <= 128):
        raise ValueError(f"BMF1 supports 1..128 entries, got {len(specs)}")
    payload = bytearray()
    items = []
    for sp in specs:
        sb = validate_sd_rel_path(sp.sd_rel_path)
        tb = validate_target_path(sp.target_path)
        digest = sha256_file(sp.src_file)
        payload.extend(STRUCT_BMF_ENTRY.pack(len(sb), len(tb), sp.entry_flags, digest))
        payload.extend(pad4_bytes(sb + b"\x00"))
        payload.extend(pad4_bytes(tb + b"\x00"))
        items.append({"sd_rel_path": sp.sd_rel_path, "target_path": sp.target_path, "sha256": digest.hex()})

    total_bytes = STRUCT_BMF_HDR.size + len(payload)
    payload_crc = zlib.crc32(payload) & 0xFFFFFFFF
    hdr = STRUCT_BMF_HDR.pack(BMF_FILE_MAGIC, ABI_VERSION, flags, len(specs), total_bytes, 0, 0, payload_crc)
    raw = hdr + bytes(payload)
    parse_bmf(raw)
    write_bundle_file(out_path, raw, [spec.src_file for spec in specs])
    return {"total_bytes": total_bytes, "payload_crc32": f"0x{payload_crc:08x}", "entries": items}


def parse_bmf(data: bytes) -> dict:
    flags, ecnt = parse_bundle_header(data, BMF_FILE_MAGIC, BMF_MAX_BYTES, "BMF1")
    pos = STRUCT_BMF_HDR.size
    entries = []
    seen: set[str] = set()
    for _ in range(ecnt):
        slen, tlen, eflags, sha = read_bundle_fields(data, pos, STRUCT_BMF_ENTRY)
        pos += STRUCT_BMF_ENTRY.size
        srel, pos = parse_bundle_path(data, pos, slen, relative=True)
        tpath, pos = parse_bundle_path(data, pos, tlen)
        if eflags or tpath in seen:
            raise ValueError(f"Unsupported BMF1 entry flags or duplicate target: {tpath}")
        seen.add(tpath)
        entries.append({"sd_rel_path": srel, "target_path": tpath, "entry_flags": eflags, "sha256": sha})
    if pos != len(data):
        raise ValueError("Trailing bytes in BMF1")
    return {"flags": flags, "entries": entries}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="A7C2 GuardState / ARD1 / BMF1 tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ms = sub.add_parser("make-state")
    p_ms.add_argument("--out", type=Path, required=True)
    p_ms.add_argument("--mode", type=int, default=MODE_DISABLED)
    p_ms.add_argument("--pending", type=int, default=0)
    p_ms.add_argument("--max-retry", type=int, default=2)
    p_ms.add_argument("--flags", type=int, default=FLAG_WBI_DROP)
    p_ms.add_argument("--health-delay", type=int, default=25)

    p_rs = sub.add_parser("read-state")
    p_rs.add_argument("state_file", type=Path)

    p_pa = sub.add_parser("pack-ard")
    p_pa.add_argument("--out", type=Path, required=True)
    p_pa.add_argument("--pair", nargs=3, action="append", metavar=("TARGET", "ORIG", "MOD"), required=True)

    p_ia = sub.add_parser("inspect-ard")
    p_ia.add_argument("ard_file", type=Path)

    p_aa = sub.add_parser("apply-ard")
    p_aa.add_argument("ard_file", type=Path)
    p_aa.add_argument("--root", type=Path, required=True)

    args = ap.parse_args(argv)
    if args.cmd == "make-state":
        st = GuardState(
            mode=args.mode,
            boot_pending=args.pending,
            max_rollback_retry=args.max_retry,
            flags=args.flags,
            health_delay_sec=args.health_delay,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(st.to_bytes())
        print(f"[OK] Wrote GuardState -> {args.out}")
    elif args.cmd == "read-state":
        print(GuardState.from_bytes(args.state_file.read_bytes()))
    elif args.cmd == "pack-ard":
        specs = [ArdInputSpec(t, Path(o), Path(m)) for t, o, m in args.pair]
        info = pack_ard(specs, args.out)
        print(f"[OK] Packed {args.out}: {info['total_bytes']} bytes, crc={info['payload_crc32']}")
    elif args.cmd == "inspect-ard":
        parsed = parse_ard(read_bundle_file(args.ard_file, ARD_MAX_BYTES))
        print(f"ARD1 {parsed['total_bytes']} B, files={len(parsed['files'])}")
        for f in parsed["files"]:
            print(f"  {f['target_path']}: orig={f['orig_size']} B, chunks={len(f['chunks'])}, sha256={f['orig_sha256'].hex()}")
    elif args.cmd == "apply-ard":
        res = apply_ard_host(args.ard_file, args.root)
        print(res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
