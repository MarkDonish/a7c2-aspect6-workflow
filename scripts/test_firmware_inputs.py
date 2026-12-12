"""Offline checks for the official input boundary. All images are synthetic."""
import hashlib
import io
from pathlib import Path
import struct
import tarfile

import pytest

from extract_targets import Ext2Reader, FatReader, extract_targets, is_bank5_uxc_path
from unpack_bodydata import extract_tar, fresh_output_dir, open_regular, verify_input


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tar_stream(members: list[tuple[str, bytes | None]]) -> io.BytesIO:
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode="w") as archive:
        for name, data in members:
            entry = tarfile.TarInfo(name)
            if data is None:
                entry.type = tarfile.SYMTYPE
                entry.linkname = "never-materialized"
                archive.addfile(entry)
            else:
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
    content.seek(0)
    return content


def test_output_reservation_never_reuses_existing_path(tmp_path: Path):
    output = tmp_path / "existing"
    output.mkdir()
    marker = output / "keep"
    marker.write_bytes(b"keep")
    with pytest.raises(FileExistsError), fresh_output_dir(output, "manifest.json"):
        pytest.fail("existing output was accepted")
    assert marker.read_bytes() == b"keep"
    alias = tmp_path / "alias"
    alias.symlink_to(output, target_is_directory=True)
    with pytest.raises(FileExistsError), fresh_output_dir(alias, "manifest.json"):
        pytest.fail("symbolic link output was accepted")


def test_output_manifest_only_on_success(tmp_path: Path):
    failed = tmp_path / "failed"
    with pytest.raises(ValueError), fresh_output_dir(failed, "manifest.json") as stage:
        (stage / "manifest.json").write_text("{}")
        raise ValueError("test failure during processing")
    assert list(failed.iterdir()) == []

    success = tmp_path / "success"
    with fresh_output_dir(success, "manifest.json") as stage:
        (stage / "manifest.json").write_text("{}")
        (stage / "asset").write_bytes(b"asset")
        assert not (success / "asset").exists()
    assert {file.name for file in success.iterdir()} == {"manifest.json", "asset"}


def test_regular_input_and_immutable_digest(tmp_path: Path):
    body = b"fixture"
    src = tmp_path / "firmware"
    src.write_bytes(body)
    with open_regular(src) as opened:
        identity = verify_input(opened, src, (len(body), digest(body)))
        assert identity[2] == len(body)
        assert opened.read() == body
    with open_regular(src) as opened, pytest.raises(ValueError, match="SHA-256"):
        verify_input(opened, src, (len(body), digest(b"unknown")))
    alias = tmp_path / "asset-link"
    alias.symlink_to(src)
    with pytest.raises(OSError):
        open_regular(alias)
    with pytest.raises(ValueError, match="regular file"):
        open_regular(tmp_path)


@pytest.mark.parametrize("name", ["../outside", "/outside", "safe/../outside", "safe\\outside", "a//b"])
def test_tar_rejects_bad_paths(tmp_path: Path, name: str):
    stage = tmp_path / "stage"
    stage.mkdir()
    with tarfile.open(fileobj=tar_stream([(name, b"x")]), mode="r|") as archive:
        with pytest.raises(ValueError, match="Unsafe input"):
            extract_tar(archive, stage, max_bytes=8)
    assert not (tmp_path / "outside").exists()


@pytest.mark.parametrize("members", [
    [("a", None), ("a/nested", b"data")],
    [("a/nested", b"data"), ("a", None)],
    [("a", b"data"), ("a", b"data")],
])
def test_tar_rejects_conflicting_entries(tmp_path: Path, members):
    with tarfile.open(fileobj=tar_stream(members), mode="r|") as archive:
        with pytest.raises(ValueError, match="Conflicting|replaces"):
            extract_tar(archive, tmp_path, max_bytes=64)
    assert not (tmp_path / "a").is_symlink()


def test_tar_enforces_total_bytes_and_keeps_symlink_metadata(tmp_path: Path):
    with tarfile.open(fileobj=tar_stream([("a", None), ("b", b"1234")]), mode="r|") as archive:
        row_a, row_b = extract_tar(archive, tmp_path, max_bytes=4)
    assert row_a["type"] == "symlink" and not (tmp_path / "a").exists()
    assert row_b["sha256"] == digest(b"1234")
    with tarfile.open(fileobj=tar_stream([("c", b"1234")]), mode="r|") as archive:
        with pytest.raises(ValueError, match="byte budget"):
            extract_tar(archive, tmp_path, max_bytes=3)
    assert not (tmp_path / "c").exists()


def tiny_fat_image(*, cycle: bool = False) -> bytearray:
    data = bytearray(32 * 512)
    data[510:512] = b"\x55\xaa"
    struct.pack_into("<HBHBHH", data, 11, 512, 1, 1, 1, 16, 32)
    struct.pack_into("<H", data, 22, 1)
    data[512 + 3:512 + 5] = b"\xff\x0f"
    for off in (1024, 1536) if cycle else (1024,):
        data[off:off + 11] = b"FIXTURE    "
        data[off + 11] = 16
        struct.pack_into("<H", data, off + 26, 2)
    return data


def test_fat_rejects_geometry_and_directory_cycles(tmp_path: Path):
    invalid = tmp_path / "wrong-fat"
    image = tiny_fat_image()
    assert len(image) == 32 * 512
    image[13] = 0
    invalid.write_bytes(image)
    with pytest.raises(ValueError, match="Invalid FAT geometry"):
        FatReader(invalid)
    image = tiny_fat_image(cycle=True)
    src = tmp_path / "cyclic-fat"
    src.write_bytes(image)
    with FatReader(src) as reader, pytest.raises(ValueError, match="Cyclic"):
        reader.walk()


def tiny_ext2_image() -> bytearray:
    data = bytearray(8 * 1024)
    struct.pack_into("<II", data, 1024, 8, 8)
    struct.pack_into("<I", data, 1024 + 20, 1)
    struct.pack_into("<I", data, 1024 + 32, 8)
    struct.pack_into("<I", data, 1024 + 40, 8)
    struct.pack_into("<H", data, 1024 + 56, 0xEF53)
    struct.pack_into("<I", data, 2048 + 8, 3)
    root = 3072 + 128
    struct.pack_into("<H", data, root, 0o40755)
    struct.pack_into("<I", data, root + 4, 1024)
    struct.pack_into("<I", data, root + 40, 4)
    return data


def test_ext2_rejects_invalid_directory_record_and_geometry(tmp_path: Path):
    src = tmp_path / "bad-ext2"
    image = tiny_ext2_image()
    struct.pack_into("<IHBB", image, 4096, 2, 12, 8, 2)
    src.write_bytes(image)
    with Ext2Reader(src) as reader, pytest.raises(ValueError, match="Malformed ext2 directory"):
        reader.walk()
    struct.pack_into("<I", image, 1024 + 24, 0xFFFFFFFF)
    src.write_bytes(image)
    with pytest.raises(ValueError, match="Unsupported ext2 block size"):
        Ext2Reader(src)


def test_extractor_rejects_output_inside_input_and_selects_exact_guest_path(tmp_path: Path):
    with pytest.raises(ValueError, match="separate"):
        extract_targets(tmp_path, tmp_path / "nested")
    assert not (tmp_path / "nested").exists()
    assert is_bank5_uxc_path("/share/app/string_english_horizontal.uxc")
    assert not is_bank5_uxc_path("/share/app/nested/string_english_horizontal.uxc")
    assert not is_bank5_uxc_path("/share/app/string_english.uxc")
