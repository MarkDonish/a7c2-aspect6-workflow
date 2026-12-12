"""Synthetic host-path and file-descriptor contracts for the Unicorn fixture."""
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X8,
)

import arm64_sandbox as s


@pytest.fixture
def shell(tmp_path):
    root = tmp_path / "scratch"
    root.mkdir()
    sd_root = tmp_path / "sd"
    sd_root.mkdir()
    sandbox = s.Arm64ShimSandbox(Path("unused.elf"), root, sd_root_dir=sd_root)
    return FixtureCalls(sandbox), root, sd_root


class FixtureCalls:
    PATH = 0x1000
    DATA = 0x1100

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(self.PATH, 0x1000)

    def call(self, number, *args):
        regs = (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4)
        for i, reg in enumerate(regs):
            self.uc.reg_write(reg, args[i] & ((1 << 64) - 1) if i < len(args) else 0)
        self.uc.reg_write(UC_ARM64_REG_X8, number)
        self.sandbox._handle_intr(self.uc, 2, None)
        result = self.uc.reg_read(UC_ARM64_REG_X0)
        return result if result < (1 << 63) else result - (1 << 64)

    def open(self, path, flags=s.O_RDONLY, dirfd=s.AT_FDCWD):
        self.uc.mem_write(self.PATH, path.encode() + b"\x00")
        return self.call(s.SYS_openat, dirfd, self.PATH, flags)


def test_sandbox_absolute_and_relative_directory_access(shell):
    ops, root, _ = shell
    (root / "fixture").mkdir()
    (root / "fixture/value").write_bytes(b"12")
    directory = ops.open("/fixture")
    fd = ops.open("value", dirfd=directory)
    assert fd > 0
    assert ops.open("value", dirfd=fd) == -s.ENOTDIR
    assert ops.open("value", dirfd=12345) == -s.EBADF
    assert ops.open("/fixture/value", dirfd=12345) > 0
    assert ops.call(s.SYS_read, fd, ops.DATA, 2) == 2
    assert bytes(ops.uc.mem_read(ops.DATA, 2)) == b"12"


@pytest.mark.parametrize("area", ["root", "sd"])
def test_sandbox_refuses_links_and_parent_components(shell, tmp_path, area):
    ops, root, sd_root = shell
    base = root if area == "root" else sd_root
    prefix = "" if area == "root" else "/tmp/a7c2_sd"
    ops.sandbox.sd_mounted = area == "sd"
    outside = tmp_path / "fixture-data"
    outside.mkdir()
    original = outside / "value"
    original.write_bytes(b"keep")
    (base / "external").symlink_to(outside, target_is_directory=True)
    (base / "leaf").symlink_to(original)
    assert ops.open(prefix + "/external/value") == -s.EACCES
    assert ops.open(prefix + "/leaf", s.O_WRONLY) in (-s.EACCES, -s.EROFS)
    directory = ops.open(prefix or "/")
    assert ops.open("../value", dirfd=directory) == -s.EACCES
    assert original.read_bytes() == b"keep"


def test_sandbox_checks_guest_fd_access_before_io(shell):
    ops, root, _ = shell
    value = root / "value"
    value.write_bytes(b"keep")
    reader = ops.open("/value", s.O_RDONLY)
    writer = ops.open("/value", s.O_WRONLY)
    ops.uc.mem_write(ops.DATA, b"new")
    assert ops.call(s.SYS_write, reader, ops.DATA, 3) == -s.EBADF
    assert ops.call(s.SYS_pwrite64, reader, ops.DATA, 3, 0) == -s.EBADF
    assert ops.call(s.SYS_ftruncate, reader, 0) == -s.EBADF
    assert ops.call(s.SYS_read, writer, ops.DATA, 4) == -s.EBADF
    assert ops.call(s.SYS_pread64, writer, ops.DATA, 4, 0) == -s.EBADF
    assert value.read_bytes() == b"keep"
    assert ops.call(s.SYS_write, writer, ops.DATA, 3) == 3
    assert value.read_bytes() == b"newp"
