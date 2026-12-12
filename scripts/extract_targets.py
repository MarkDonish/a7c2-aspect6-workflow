#!/usr/bin/env python3
"""Pure-Python read-only FAT12/16/32 and ext2 extractor for A7C2 2.01 partitions.

Zero external tools (no debugfs, mtools, sudo, or loop mount) required.
Verifies the exact supported official partition inputs and core outputs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import struct

from unpack_bodydata import (
    EXPECTED_INPUT_SHA256,
    EXPECTED_UPDATER_BYTES,
    EXPECTED_UPDATER_SHA256,
    assert_input_unchanged,
    configure_fwtool,
    copy_stream_bounded,
    file_identity,
    fresh_output_dir,
    open_regular,
    safe_rel_path,
    verify_input,
)

# Inputs from the single supported, size- and SHA-256-pinned official 2.01 package.
OFFICIAL_PARTITIONS = {
    "nflasha3": (32_752_640, "5d8bff23ee1f2e464e36f086fb8e40fe22d3ac8c3b5b11d0a4a0f845a6f8f2c6"),
    "nflasha7": (5_222_400, "f0d6a0f38807833e8fabf161834f4ede2294ae80f34810b97b4fecfa60561f87"),
    "nflasha8": (25_102_336, "8700f570aed3eb32038f313590759736a06162f402637518f8078dd51b6f1541"),
    "nflasha15": (770_030_592, "621d152c075712369464248b0bfb46451220f6fc8e26a058a5ed5dcb898bd915"),
}
OFFICIAL_TARGETS = {
    "av-cam.bin": (13_797_088, "90343f5f2edc0393ad8809d907cfe648dfd3a82ce0ef39cf06167929d8955096"),
    "cpapp-b.bin": (18_090_880, "f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428"),
    "appFw.so": (99_960_744, "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"),
    "libmpr.so": (3_528_576, "4fb6d886c1ac620399d09c9c2ffc074315968cf0ada764062913c4e0783fc7f9"),
    "image_00_32_IPSX.uxc": (9_949_936, "d5ec718d642fa8b813cf05c45bb0bc53f68b9bc4152fe003f01cdc39efc8a9db"),
}
BANK5_HEADER = bytes.fromhex("75 78 63 07 00 00 00 00 08 00 05 00")
MAX_IMAGE_BYTES = 2 * 1024**3
MAX_FILE_BYTES = 256 * 1024**2
MAX_DIR_ENTRIES = 200_000
MAX_DIR_DEPTH = 64


def name_component(name: str) -> str:
    name = safe_rel_path(name)
    if "/" in name:
        raise ValueError(f"Filesystem entry name contains a separator: {name!r}")
    return name


class ImageReader:
    def __init__(self, image_path: Path, expected: tuple[int, str] | None = None):
        self.path = image_path
        self.f = open_regular(image_path)
        try:
            self.identity = verify_input(self.f, image_path, expected) if expected else file_identity(self.f)
            self.image_size = self.identity[2]
            if not 0 < self.image_size <= MAX_IMAGE_BYTES:
                raise ValueError(f"Unsupported filesystem image size: {self.image_size}")
            self._read_geometry()
        except BaseException:
            self.close()
            raise

    def close(self):
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, _exc, _traceback):
        try:
            if exc_type is None:
                assert_input_unchanged(self.f, self.path, self.identity)
        finally:
            self.close()

    def _pread(self, offset: int, count: int) -> bytes:
        if offset < 0 or count < 0 or offset > self.image_size - count:
            raise ValueError(f"Read outside image at 0x{offset:x}, count={count}")
        self.f.seek(offset)
        data = self.f.read(count)
        if len(data) != count:
            raise ValueError(f"Short read at 0x{offset:x} ({len(data)} < {count})")
        return data


class FatReader(ImageReader):
    def _read_geometry(self):
        b = self._pread(0, 512)
        if b[510:512] != b"\x55\xaa":
            raise ValueError(f"{self.path.name}: missing FAT boot signature")
        self.sector = struct.unpack_from("<H", b, 11)[0]
        self.spc = b[13]
        reserved = struct.unpack_from("<H", b, 14)[0]
        self.nfats = b[16]
        roots = struct.unpack_from("<H", b, 17)[0]
        total = struct.unpack_from("<H", b, 19)[0] or struct.unpack_from("<I", b, 32)[0]
        self.fat_sectors = struct.unpack_from("<H", b, 22)[0] or struct.unpack_from("<I", b, 36)[0]
        if (self.sector not in (512, 1024, 2048, 4096)
                or self.spc not in (1, 2, 4, 8, 16, 32, 64, 128)
                or reserved == 0 or self.nfats not in (1, 2) or self.fat_sectors == 0):
            raise ValueError("Invalid FAT geometry")
        self.fs_bytes = total * self.sector
        root_secs = (roots * 32 + self.sector - 1) // self.sector
        self.data_sector = reserved + self.nfats * self.fat_sectors + root_secs
        if total <= self.data_sector or self.fs_bytes > self.image_size:
            raise ValueError("FAT geometry exceeds image bounds")
        self.clusters = (total - self.data_sector) // self.spc
        self.bits = 12 if self.clusters < 4085 else 16 if self.clusters < 65525 else 32
        self.fat_start = reserved * self.sector
        self.fat_bytes = self.fat_sectors * self.sector
        fat_entry_bytes = 2 if self.bits == 12 else self.bits // 8
        if self.clusters == 0 or (self.clusters + 1) * self.bits // 8 + fat_entry_bytes > self.fat_bytes:
            raise ValueError("FAT table cannot hold the declared clusters")
        self.root_offset = (reserved + self.nfats * self.fat_sectors) * self.sector
        self.root_slots = roots
        self.cluster_bytes = self.sector * self.spc
        self.root_cluster = struct.unpack_from("<I", b, 44)[0] if self.bits == 32 else 0
        if (self.bits == 32 and not 2 <= self.root_cluster < self.clusters + 2) or (self.bits != 32 and roots == 0):
            raise ValueError("Invalid FAT root directory")

    def fat(self, cluster: int) -> int:
        if not 2 <= cluster < self.clusters + 2:
            raise ValueError(f"Invalid FAT table entry: {cluster}")
        offset = cluster * self.bits // 8
        if self.bits == 12:
            val = struct.unpack_from("<H", self._pread(self.fat_start + offset, 2), 0)[0]
            return (val >> 4 if cluster & 1 else val) & 0xFFF
        val = int.from_bytes(self._pread(self.fat_start + offset, self.bits // 8), "little")
        return val & (0xFFFF if self.bits == 16 else 0x0FFFFFFF)

    def chain(self, start: int) -> list[int]:
        eoc = {12: 0xFF8, 16: 0xFFF8, 32: 0x0FFFFFF8}[self.bits]
        res = []
        seen = set()
        cur = start
        while True:
            if cur < 2 or cur >= self.clusters + 2 or cur in seen:
                raise ValueError(f"Invalid cluster in chain: {cur}")
            seen.add(cur)
            res.append(cur)
            nxt = self.fat(cur)
            if nxt >= eoc:
                break
            cur = nxt
        return res

    def cluster_offset(self, cluster: int) -> int:
        return (self.data_sector + (cluster - 2) * self.spc) * self.sector

    def _decode_name(self, raw: bytes, lfn: list[bytes]) -> str:
        if lfn:
            units = b"".join(s[1:11] + s[14:26] + s[28:32] for s in reversed(lfn))
            vals = struct.unpack("<" + "H" * (len(units) // 2), units)
            if 0 in vals:
                units = units[: vals.index(0) * 2]
            return units.decode("utf-16le", errors="strict")
        short = raw[:11]
        if short[0] == 5:
            short = b"\xe5" + short[1:]
        base = short[:8].rstrip(b" ")
        ext = short[8:11].rstrip(b" ")
        b_str = base.decode("cp850").lower() if (raw[12] & 8) else base.decode("cp850")
        if ext:
            e_str = ext.decode("cp850").lower() if (raw[12] & 16) else ext.decode("cp850")
            return f"{b_str}.{e_str}"
        return b_str

    def _dir_records(self, cluster: int):
        if cluster == 0:
            data = self._pread(self.root_offset, self.root_slots * 32)
            for pos in range(0, len(data), 32):
                yield data[pos : pos + 32]
        else:
            for cl in self.chain(cluster):
                data = self._pread(self.cluster_offset(cl), self.cluster_bytes)
                for pos in range(0, len(data), 32):
                    yield data[pos : pos + 32]

    def walk(self) -> dict[str, dict]:
        entries: dict[str, dict] = {}
        pending = [("/", self.root_cluster, 0)]
        visited_dirs: set[int] = set()
        while pending:
            parent, cluster, depth = pending.pop()
            if cluster in visited_dirs or depth > MAX_DIR_DEPTH:
                raise ValueError(f"Cyclic or excessively deep FAT directory: {parent}")
            visited_dirs.add(cluster)
            lfn: list[bytes] = []
            for raw in self._dir_records(cluster):
                if raw[0] == 0:
                    break
                if raw[0] == 0xE5:
                    lfn = []
                    continue
                if raw[11] == 15:
                    lfn.append(raw)
                    if len(lfn) > 20:
                        raise ValueError("FAT long filename exceeds maximum length")
                    continue
                attr = raw[11]
                if attr & 8:
                    lfn = []
                    continue
                if raw[:11] in (b".          ", b"..         "):
                    lfn = []
                    continue
                name = name_component(self._decode_name(raw, lfn))
                lfn = []
                start = struct.unpack_from("<H", raw, 26)[0]
                if self.bits == 32:
                    start |= struct.unpack_from("<H", raw, 20)[0] << 16
                size = struct.unpack_from("<I", raw, 28)[0]
                path = parent.rstrip("/") + "/" + name
                if path in entries or len(entries) >= MAX_DIR_ENTRIES:
                    raise ValueError(f"Duplicate or excess FAT directory entry: {path}")
                cs = raw[13]
                is_dir = bool(attr & 16)
                is_sym = False
                if (attr & 4) and not is_dir and (cs & 1) and ((cs >> 5) == 1) and size <= 4096:
                    is_sym = True
                if is_dir:
                    entries[path] = {"type": "dir", "cluster": start, "size": 0}
                    pending.append((path, start, depth + 1))
                elif is_sym:
                    entries[path] = {"type": "symlink", "cluster": start, "size": size}
                else:
                    entries[path] = {"type": "file", "cluster": start, "size": size}
        return entries

    def read_file(self, info: dict) -> bytes:
        size = info["size"]
        if size == 0:
            return b""
        if not 0 < size <= MAX_FILE_BYTES or info["cluster"] == 0:
            raise ValueError("Invalid FAT file size or initial cluster")
        chunks = []
        rem = size
        for cl in self.chain(info["cluster"]):
            take = min(rem, self.cluster_bytes)
            chunks.append(self._pread(self.cluster_offset(cl), take))
            rem -= take
            if rem <= 0:
                break
        if rem != 0:
            raise ValueError(f"Truncated FAT chain, missing {rem} bytes")
        return b"".join(chunks)

    def extract_to(self, info: dict, dst: Path) -> str:
        dst.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256()
        size = info["size"]
        if not 0 <= size <= MAX_FILE_BYTES or (size and info["cluster"] == 0):
            raise ValueError("Invalid FAT file size or initial cluster")
        with dst.open("xb") as out:
            if size > 0:
                rem = size
                for cl in self.chain(info["cluster"]):
                    take = min(rem, self.cluster_bytes)
                    buf = self._pread(self.cluster_offset(cl), take)
                    out.write(buf)
                    h.update(buf)
                    rem -= take
                    if rem <= 0:
                        break
                if rem != 0:
                    raise ValueError(f"Truncated FAT chain for {dst}, missing {rem} bytes")
        return h.hexdigest()


class Ext2Reader(ImageReader):
    def _read_geometry(self):
        sb = self._pread(1024, 1024)
        magic = struct.unpack_from("<H", sb, 56)[0]
        if magic != 0xEF53:
            raise ValueError(f"{self.path.name}: bad ext2 magic 0x{magic:04x}")
        self.inodes_count, self.blocks_count = struct.unpack_from("<II", sb, 0)
        self.first_data_block, log_bs = struct.unpack_from("<II", sb, 20)
        self.blocks_per_group = struct.unpack_from("<I", sb, 32)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 40)[0]
        self.rev_level = struct.unpack_from("<I", sb, 76)[0]
        if log_bs > 2 or self.rev_level not in (0, 1):
            raise ValueError("Unsupported ext2 block size or revision")
        self.block_size = 1024 << log_bs
        self.inode_size = struct.unpack_from("<H", sb, 88)[0] if self.rev_level >= 1 else 128
        if (self.first_data_block != (self.block_size == 1024)
                or not 0 < self.blocks_per_group <= 8 * self.block_size
                or not 0 < self.inodes_per_group <= 8 * self.block_size
                or self.inode_size not in (128, 256, 512, 1024, 2048, 4096)
                or self.inode_size > self.block_size
                or self.blocks_count <= self.first_data_block
                or self.blocks_count * self.block_size > self.image_size):
            raise ValueError("Invalid ext2 geometry")
        self.groups_count = (self.blocks_count - self.first_data_block + self.blocks_per_group - 1) // self.blocks_per_group
        if not 2 <= self.inodes_count <= self.groups_count * self.inodes_per_group:
            raise ValueError("Invalid ext2 inode count")
        gdt_block = self.first_data_block + 1
        gdt_data = self._pread(gdt_block * self.block_size, self.groups_count * 32)
        self.inode_tables = [
            struct.unpack_from("<I", gdt_data, g * 32 + 8)[0] for g in range(self.groups_count)
        ]
        inode_blocks = (self.inodes_per_group * self.inode_size + self.block_size - 1) // self.block_size
        if any(start <= self.first_data_block or start > self.blocks_count - inode_blocks for start in self.inode_tables):
            raise ValueError("Invalid ext2 inode table")

    def _read_block(self, blk: int) -> bytes:
        if blk == 0:
            return b"\x00" * self.block_size
        if not self.first_data_block <= blk < self.blocks_count:
            raise ValueError(f"Invalid ext2 block: {blk}")
        return self._pread(blk * self.block_size, self.block_size)

    def read_inode(self, ino: int) -> dict:
        if not 1 <= ino <= self.inodes_count:
            raise ValueError(f"Invalid ext2 inode number: {ino}")
        grp = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        off = self.inode_tables[grp] * self.block_size + idx * self.inode_size
        raw = self._pread(off, self.inode_size)
        i_mode = struct.unpack_from("<H", raw, 0)[0]
        i_size_lo = struct.unpack_from("<I", raw, 4)[0]
        i_blocks_512 = struct.unpack_from("<I", raw, 28)[0]
        i_flags = struct.unpack_from("<I", raw, 32)[0]
        if i_flags & 0x80000:
            raise ValueError(f"Inode {ino} uses extents (unexpected in ext2)")
        i_blocks = struct.unpack_from("<15I", raw, 40)
        i_size_hi = struct.unpack_from("<I", raw, 108)[0] if (self.rev_level >= 1 and stat.S_ISREG(i_mode)) else 0
        size = i_size_lo | (i_size_hi << 32)
        return {"ino": ino, "mode": i_mode, "size": size, "blocks": i_blocks, "blocks_512": i_blocks_512}

    def _iter_data_blocks(self, inode: dict):
        size = inode["size"]
        if size == 0:
            return
        n_blocks = (size + self.block_size - 1) // self.block_size
        ptrs_per_blk = self.block_size // 4
        b = inode["blocks"]
        if not 0 < size <= MAX_FILE_BYTES or n_blocks > 12 + sum(ptrs_per_blk ** depth for depth in (1, 2, 3)):
            raise ValueError("Ext2 inode exceeds supported file size")
        yielded = 0

        def walk_indirect(blk_num: int, depth: int):
            nonlocal yielded
            if yielded >= n_blocks:
                return
            if blk_num == 0:
                zeros = min(n_blocks - yielded, ptrs_per_blk ** depth)
                for _ in range(zeros):
                    if yielded >= n_blocks:
                        return
                    yielded += 1
                    yield 0
                return
            data = self._read_block(blk_num)
            ptrs = struct.unpack(f"<{ptrs_per_blk}I", data)
            for p in ptrs:
                if yielded >= n_blocks:
                    return
                if depth == 1:
                    yielded += 1
                    yield p
                else:
                    yield from walk_indirect(p, depth - 1)

        for i in range(12):
            if yielded >= n_blocks:
                return
            yielded += 1
            yield b[i]
        if yielded < n_blocks:
            yield from walk_indirect(b[12], 1)
        if yielded < n_blocks:
            yield from walk_indirect(b[13], 2)
        if yielded < n_blocks:
            yield from walk_indirect(b[14], 3)

    def read_file_bytes(self, inode: dict) -> bytes:
        fmt = stat.S_IFMT(inode["mode"])
        if fmt == stat.S_IFLNK and inode["blocks_512"] == 0 and inode["size"] <= 60:
            return struct.pack("<15I", *inode["blocks"])[: inode["size"]]
        out = bytearray()
        rem = inode["size"]
        for blk in self._iter_data_blocks(inode):
            take = min(rem, self.block_size)
            out.extend(self._read_block(blk)[:take])
            rem -= take
            if rem <= 0:
                break
        if rem:
            raise ValueError(f"Truncated ext2 inode, missing {rem} bytes")
        return bytes(out)

    def extract_to(self, inode: dict, dst: Path) -> str:
        dst.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256()
        rem = inode["size"]
        with dst.open("xb") as out:
            for blk in self._iter_data_blocks(inode):
                take = min(rem, self.block_size)
                chunk = self._read_block(blk)[:take]
                out.write(chunk)
                h.update(chunk)
                rem -= take
                if rem <= 0:
                    break
        if rem != 0:
            raise ValueError(f"Truncated ext2 read for {dst}, missing {rem} bytes")
        return h.hexdigest()

    def walk(self) -> dict[str, dict]:
        entries: dict[str, dict] = {}
        visited_dirs: set[int] = set()
        pending = [("/", 2, 0)]
        while pending:
            parent, dir_ino, depth = pending.pop()
            if dir_ino in visited_dirs or depth > MAX_DIR_DEPTH:
                raise ValueError(f"Cyclic or excessively deep ext2 directory: {parent}")
            visited_dirs.add(dir_ino)
            dir_inode = self.read_inode(dir_ino)
            if not stat.S_ISDIR(dir_inode["mode"]) or dir_inode["size"] % self.block_size:
                raise ValueError(f"Invalid ext2 directory inode: {dir_ino}")
            raw = self.read_file_bytes(dir_inode)
            pos = 0
            while pos + 8 <= len(raw):
                ino, rec_len, name_len, _ftype = struct.unpack_from("<IHBB", raw, pos)
                block_remaining = self.block_size - pos % self.block_size
                if rec_len < 8 or rec_len % 4 or rec_len > block_remaining or name_len > rec_len - 8:
                    raise ValueError(f"Malformed ext2 directory record in inode {dir_ino} at {pos}")
                if ino and not name_len:
                    raise ValueError(f"Empty ext2 directory name in inode {dir_ino}")
                if ino:
                    name = raw[pos + 8 : pos + 8 + name_len].decode("utf-8")
                    if name not in (".", ".."):
                        path = parent.rstrip("/") + "/" + name_component(name)
                        if path in entries or len(entries) >= MAX_DIR_ENTRIES:
                            raise ValueError(f"Duplicate or excess ext2 entry: {path}")
                        node = self.read_inode(ino)
                        kind_bits = stat.S_IFMT(node["mode"])
                        if kind_bits == stat.S_IFDIR:
                            entries[path] = {"type": "dir", "ino": ino, "size": 0, "mode": oct(node["mode"])}
                            pending.append((path, ino, depth + 1))
                        elif kind_bits == stat.S_IFLNK:
                            target = self.read_file_bytes(node).decode("utf-8", errors="replace")
                            entries[path] = {"type": "symlink", "ino": ino, "size": node["size"], "target": target}
                        elif kind_bits == stat.S_IFREG:
                            entries[path] = {"type": "file", "ino": ino, "size": node["size"], "mode": oct(node["mode"])}
                        else:
                            entries[path] = {"type": "special", "ino": ino, "size": 0, "mode": oct(node["mode"])}
                pos += rec_len
        return entries


def official_target_info(dst: Path, digest: str, guest_path: str, partition: str) -> dict:
    size = dst.stat().st_size
    if dst.name in OFFICIAL_TARGETS and (size, digest) != OFFICIAL_TARGETS[dst.name]:
        raise ValueError(f"Unexpected official 2.01 target {guest_path}: {size} bytes, SHA-256 {digest}")
    return {"source_part": partition, "guest_path": guest_path, "bytes": size, "sha256": digest}


def extract_fat_target(part_dir: Path, targets: Path, manifest: dict, partition: str, name: str) -> None:
    with FatReader(part_dir / partition, OFFICIAL_PARTITIONS[partition]) as reader:
        entries = reader.walk()
        manifest["partitions"][partition] = [
            {"path": key, "type": info["type"], "size": info["size"]}
            for key, info in sorted(entries.items())
        ]
        guest = f"/{name}"
        if entries.get(guest, {}).get("type") != "file":
            raise ValueError(f"Missing required file in {partition}: {guest}")
        dst = targets / name
        digest = reader.extract_to(entries[guest], dst)
        manifest["targets"][name] = official_target_info(dst, digest, guest, partition)


def is_bank5_uxc_path(guest_path: str) -> bool:
    path = PurePosixPath(guest_path)
    return (
        path.parent == PurePosixPath("/share/app")
        and path.name.startswith("string_")
        and path.name.endswith(("_horizontal.uxc", "_vertical.uxc"))
    )


def extract_usr(part_dir: Path, targets: Path, boot_audit: Path, manifest: dict) -> None:
    partition = "nflasha15"
    with Ext2Reader(part_dir / partition, OFFICIAL_PARTITIONS[partition]) as reader:
        entries = reader.walk()
        for name in ("appFw.so", "libmpr.so"):
            guest = f"/lib/{name}"
            if entries.get(guest, {}).get("type") != "file":
                raise ValueError(f"Missing required file in {partition}: {guest}")
            dst = targets / name
            digest = reader.extract_to(reader.read_inode(entries[guest]["ino"]), dst)
            manifest["targets"][name] = official_target_info(dst, digest, guest, partition)

        uxc = {guest: info for guest, info in entries.items()
               if info["type"] == "file" and PurePosixPath(guest).parent == PurePosixPath("/share/app")
               and guest.endswith(".uxc")}
        bank5 = sorted(guest for guest in uxc if is_bank5_uxc_path(guest))
        if len(bank5) != 68:
            raise ValueError(f"Expected 68 official bank-5 UXC files, got {len(bank5)}")
        # Keep image and non-string resources plus the older surveys' English bank samples.
        chosen = set(bank5)
        chosen.update(guest for guest in uxc if not PurePosixPath(guest).name.startswith("string_"))
        chosen.update(guest for guest in uxc if PurePosixPath(guest).name in {
            "string_english.uxc", "string_english_f.uxc", "string_english_g.uxc", "string_english_func_j.uxc",
        })
        if "/share/app/image_00_32_IPSX.uxc" not in chosen:
            raise ValueError("Missing required official image_00_32_IPSX.uxc")
        out = []
        bank5_set = set(bank5)
        for guest in sorted(chosen):
            dst = targets / "uxc" / PurePosixPath(guest).name
            digest = reader.extract_to(reader.read_inode(uxc[guest]["ino"]), dst)
            record = official_target_info(dst, digest, guest, partition)
            if guest in bank5_set:
                with dst.open("rb") as blob:
                    if blob.read(len(BANK5_HEADER)) != BANK5_HEADER:
                        raise ValueError(f"Unexpected bank-5 string resource header: {guest}")
            out.append(record)
        manifest["targets"]["uxc_extracted"] = out
        manifest["uxc_inventory"] = {
            "total_uxc": len(uxc),
            "bank5_paths": bank5,
            "bank5_count": len(bank5),
        }
        manifest["boot_audit"]["nflasha15_boot_scripts_extracted"] = extract_boot_files(
            reader, entries, boot_audit / partition, ("/etc/", "/bin/", "/sbin/"),
        )


def extract_boot_files(reader: Ext2Reader, entries: dict, out_dir: Path, directory_prefixes: tuple[str, ...]) -> list[str]:
    selected = []
    for guest, info in sorted(entries.items()):
        if info["type"] != "file" or info["size"] > 512 * 1024 or guest.startswith("/share/"):
            continue
        if guest in ("/init", "/version.txt") or guest.startswith(directory_prefixes) or guest.endswith((".sh", ".conf")):
            relative = safe_rel_path(guest.removeprefix("/"))
            reader.extract_to(reader.read_inode(info["ino"]), out_dir / relative)
            selected.append(guest)
    return selected


def extract_updater(source: Path, boot_audit: Path, squashfs) -> list[str]:
    chosen = []
    with open_regular(source) as stream:
        identity = verify_input(stream, source, (EXPECTED_UPDATER_BYTES, EXPECTED_UPDATER_SHA256))
        for item in squashfs.readSquashfs(stream):
            if not stat.S_ISREG(item.mode) or item.contents is None:
                continue
            if not (item.path.endswith((".sh", ".txt")) or item.path.startswith("/config/")):
                continue
            relative = safe_rel_path(item.path.removeprefix("/"))
            if not 0 <= item.size <= EXPECTED_UPDATER_BYTES:
                raise ValueError(f"Unexpected updater file size: {item.path}")
            dst = boot_audit / "updater_squashfs" / relative
            dst.parent.mkdir(parents=True, exist_ok=True)
            size, _ = copy_stream_bounded(item.contents, dst, item.size)
            if size != item.size:
                raise ValueError(f"Truncated updater file: {item.path}")
            chosen.append(item.path)
        assert_input_unchanged(stream, source, identity)
    return sorted(chosen)


def extract_targets(extracted_dir: Path, output_dir: Path, fwtool_path: Path | None = None) -> None:
    extracted_dir = extracted_dir.resolve(strict=True)
    if output_dir.resolve().is_relative_to(extracted_dir):
        raise ValueError("Output directory must be separate from the extracted firmware input")
    part_dir = extracted_dir / "fdat_tar" / "0700_part_image" / "dev"
    configure_fwtool(fwtool_path)
    from fwtool.archive import squashfs  # type: ignore

    with fresh_output_dir(output_dir, "targets_manifest.json") as staging:
        targets = staging / "targets"
        targets.mkdir()
        boot_audit = staging / "boot_audit"
        manifest: dict = {
            "source": {"model": "ILCE-7CM2", "firmware": "2.01", "bodydata_sha256": EXPECTED_INPUT_SHA256},
            "partitions": {}, "targets": {}, "uxc_inventory": {}, "boot_audit": {},
        }
        extract_fat_target(part_dir, targets, manifest, "nflasha3", "av-cam.bin")
        extract_fat_target(part_dir, targets, manifest, "nflasha8", "cpapp-b.bin")
        extract_usr(part_dir, targets, boot_audit, manifest)

        partition = "nflasha7"
        with Ext2Reader(part_dir / partition, OFFICIAL_PARTITIONS[partition]) as reader:
            manifest["boot_audit"]["nflasha7_extracted_files"] = extract_boot_files(
                reader, reader.walk(), boot_audit / partition, ("/etc/", "/sbin/init", "/root/"),
            )
        manifest["boot_audit"]["updater_squashfs_extracted"] = extract_updater(
            extracted_dir / "updater.squashfs", boot_audit, squashfs,
        )
        (staging / "targets_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extracted-dir", type=Path, required=True, help="Directory made by unpack_bodydata.py")
    parser.add_argument("--output-dir", type=Path, required=True, help="New directory in an existing private parent")
    parser.add_argument("--fwtool-path", type=Path, help="Local directory containing the audited fwtool package")
    args = parser.parse_args()
    extract_targets(args.extracted_dir, args.output_dir, args.fwtool_path)
    print(f"Verified target manifest: {args.output_dir / 'targets_manifest.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
