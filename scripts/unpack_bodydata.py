#!/usr/bin/env python3
"""Validate and unpack a user-supplied Sony ILCE-7CM2 2.01 BODYDATA.DAT offline."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile
import tempfile
from typing import BinaryIO, Iterator

EXPECTED_INPUT_BYTES = 1_139_929_560
EXPECTED_INPUT_SHA256 = "eb4943e6099754d64deaef5047942e9bfe258f232d0b7bc39fa23b3cd10e1e31"
EXPECTED_PLAIN_SHA256 = "03eee07301010ff644fae1073f7c7f6dd2d60278f18aa3e6053938d5f1426d1f"
EXPECTED_UPDATER_BYTES = 1_253_376
EXPECTED_UPDATER_SHA256 = "788db9cdfb38edc171686b07635efea397279c303cef49308d8303601d0dcf0e"
EXPECTED_FIRMWARE_ID = (0x20030014, 0, "2.01")
COPY_BLOCK_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 4096


def safe_rel_path(name: str) -> str:
    if not isinstance(name, str) or not name or name.startswith("/") or "\\" in name:
        raise ValueError(f"Unsafe input member path: {name!r}")
    parts = name.split("/")
    if any(p in ("", ".", "..") or ":" in p or any(ord(c) < 32 or ord(c) == 127 for c in p) for p in parts):
        raise ValueError(f"Unsafe input path components: {name!r}")
    return name


def file_identity(src: BinaryIO) -> tuple[int, int, int, int, int]:
    info = os.fstat(src.fileno())
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def open_regular(path: Path) -> BinaryIO:
    if not hasattr(os, "O_NOFOLLOW") and path.is_symlink():
        raise ValueError(f"Input must be a regular file: {path}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"Input must be a regular file: {path}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def verify_input(src: BinaryIO, path: Path, expected: tuple[int, str]) -> tuple[int, int, int, int, int]:
    identity = file_identity(src)
    expected_size, expected_hash = expected
    if identity[2] != expected_size:
        raise ValueError(f"Unexpected input size for {path.name}: {identity[2]} != {expected_size}")
    src.seek(0)
    digest = hashlib.file_digest(src, "sha256").hexdigest()
    if digest != expected_hash:
        raise ValueError(f"Unexpected official 2.01 input SHA-256 for {path.name}: {digest}")
    assert_input_unchanged(src, path, identity)
    src.seek(0)
    return identity


def assert_input_unchanged(src: BinaryIO, path: Path, identity: tuple[int, int, int, int, int]) -> None:
    if file_identity(src) != identity:
        raise ValueError(f"Input changed during processing: {path}")


def configure_fwtool(path: Path | None) -> None:
    if path is None:
        value = os.environ.get("A7C2_FWTOOL_PATH")
        path = Path(value) if value else None
    if path is not None:
        vendor = path.expanduser().resolve(strict=True)
        if not (vendor / "fwtool").is_dir():
            raise ValueError(f"Expected a directory containing the fwtool package: {vendor}")
        if str(vendor) not in sys.path:
            sys.path.insert(0, str(vendor))


@contextmanager
def fresh_output_dir(output_dir: Path, manifest_name: str) -> Iterator[Path]:
    """Reserve a new private directory and publish the completion manifest last."""
    output_dir = output_dir.absolute()
    output_dir.mkdir(mode=0o700, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix=".incomplete-", dir=output_dir) as temporary:
        staging = Path(temporary)
        yield staging
        manifest = staging / manifest_name
        if not manifest.is_file():
            raise RuntimeError("Output manifest was not written")
        for child in sorted(staging.iterdir()):
            if child != manifest:
                child.rename(output_dir / child.name)
        manifest.rename(output_dir / manifest_name)


def copy_stream_bounded(src: BinaryIO, dst: Path, limit: int) -> tuple[int, str]:
    if limit < 0:
        raise ValueError(f"Negative byte limit for {dst.name}: {limit}")
    digest = hashlib.sha256()
    total = 0
    with dst.open("xb") as out:
        while block := src.read(min(COPY_BLOCK_BYTES, limit - total + 1)):
            total += len(block)
            if total > limit:
                raise ValueError(f"Stream exceeds limit {limit}: {total}")
            out.write(block)
            digest.update(block)
    return total, digest.hexdigest()


def extract_tar(archive: tarfile.TarFile, output: Path, max_bytes: int) -> list[dict]:
    """Extract plain regular files and directories. Record symlinks as metadata."""
    seen: set[str] = set()
    dirs_created: set[str] = set()
    non_dirs: set[str] = set()
    rows: list[dict] = []
    total_bytes = 0
    for entry in archive:
        if len(rows) >= MAX_ARCHIVE_ENTRIES:
            raise ValueError("Firmware archive exceeds the supported entry count")
        rel = safe_rel_path(entry.name)
        parents = {str(parent) for parent in PurePosixPath(rel).parents}
        if rel in seen or parents & non_dirs:
            raise ValueError(f"Conflicting firmware archive member: {rel}")
        if not entry.isdir() and rel in dirs_created:
            raise ValueError(f"Firmware archive member replaces a directory: {rel}")
        seen.add(rel)
        dirs_created.update(parents)

        row = {"path": rel, "size": 0, "mode": oct(entry.mode), "uid": entry.uid, "gid": entry.gid}
        target = output / rel
        if entry.isdir():
            target.mkdir(parents=True, exist_ok=True)
            row["type"] = "dir"
        elif entry.isfile() and not entry.issparse():
            total_bytes += entry.size
            if entry.size < 0 or total_bytes > max_bytes:
                raise ValueError("Firmware archive exceeds the supported byte budget")
            target.parent.mkdir(parents=True, exist_ok=True)
            stream = archive.extractfile(entry)
            if stream is None:
                raise ValueError(f"Cannot extract file stream: {rel}")
            with stream:
                actual, sha256 = copy_stream_bounded(stream, target, entry.size)
            if actual != entry.size:
                raise ValueError(f"Size mismatch for {rel}: {actual} != {entry.size}")
            row.update(type="file", size=actual, sha256=sha256)
            non_dirs.add(rel)
        elif entry.issym():
            row.update(type="symlink", target=entry.linkname)
            non_dirs.add(rel)
        else:
            raise ValueError(f"Unsupported tar entry type for {rel}: {entry.type!r}")
        rows.append(row)
    return sorted(rows, key=lambda row: row["path"])


def unpack_bodydata(bodydata: Path, output_dir: Path, fwtool_path: Path | None = None) -> None:
    with open_regular(bodydata) as src:
        identity = verify_input(src, bodydata, (EXPECTED_INPUT_BYTES, EXPECTED_INPUT_SHA256))
        configure_fwtool(fwtool_path)
        from fwtool.sony import dat, fdat  # type: ignore

        with fresh_output_dir(output_dir, "bodydata_inventory.json") as staging:
            unpack_verified(src, staging, dat, fdat)
            assert_input_unchanged(src, bodydata, identity)


def unpack_verified(src: BinaryIO, staging: Path, dat, fdat) -> None:
    container = dat.readDat(src)
    crypter_name, plaintext = fdat.decryptFdat(container.firmwareData)
    if crypter_name != "CXD90057_k8":
        raise ValueError(f"Unexpected decrypter: {crypter_name}")
    temp_fdat = staging / ".firmware.fdat"
    _, plain_sha = copy_stream_bounded(plaintext, temp_fdat, 2 * EXPECTED_INPUT_BYTES)
    if plain_sha != EXPECTED_PLAIN_SHA256:
        raise ValueError("Decrypted FDAT SHA-256 mismatch")

    with temp_fdat.open("rb") as clear:
        parts = fdat.readFdat(clear)
        firmware_id = parts.model, parts.region, parts.version
        if firmware_id != EXPECTED_FIRMWARE_ID:
            raise ValueError(f"Unexpected firmware model, region or version: {firmware_id}")
        updater_path = staging / "updater.squashfs"
        updater = copy_stream_bounded(parts.fs, updater_path, EXPECTED_UPDATER_BYTES)
        if updater != (EXPECTED_UPDATER_BYTES, EXPECTED_UPDATER_SHA256):
            raise ValueError("Updater size or SHA-256 mismatch")
        tar_dir = staging / "fdat_tar"
        tar_dir.mkdir()
        with tarfile.open(fileobj=parts.firmware, mode="r|") as archive:
            rows = extract_tar(archive, tar_dir, max_bytes=EXPECTED_INPUT_BYTES)
    temp_fdat.unlink()

    inventory = {
        "model": "ILCE-7CM2",
        "model_code": f"0x{EXPECTED_FIRMWARE_ID[0]:08x}",
        "version": EXPECTED_FIRMWARE_ID[2],
        "region": EXPECTED_FIRMWARE_ID[1],
        "input_bytes": EXPECTED_INPUT_BYTES,
        "input_sha256": EXPECTED_INPUT_SHA256,
        "plain_fdat_sha256": EXPECTED_PLAIN_SHA256,
        "updater_squashfs": {"bytes": updater[0], "sha256": updater[1]},
        "member_count": len(rows),
        "members": rows,
    }
    (staging / "bodydata_inventory.json").write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--official-bodydata", type=Path, required=True, help="Local Sony ILCE-7CM2 2.01 BODYDATA.DAT")
    parser.add_argument("--output-dir", type=Path, required=True, help="New directory in an existing private parent")
    parser.add_argument("--fwtool-path", type=Path, help="Local directory containing the audited fwtool package")
    args = parser.parse_args()
    unpack_bodydata(args.official_bodydata, args.output_dir, args.fwtool_path)
    print(f"Verified extraction inventory: {args.output_dir / 'bodydata_inventory.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
