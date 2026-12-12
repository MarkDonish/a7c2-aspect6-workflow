"""Unicorn UC_ARCH_ARM64 syscall sandbox for running compiled bootin_shim.elf."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_PROT_ALL,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X29,
    UC_ARM64_REG_X30,
)

# Linux AArch64 syscall numbers
SYS_mkdirat = 34
SYS_unlinkat = 35
SYS_renameat = 38
SYS_umount2 = 39
SYS_mount = 40
SYS_ftruncate = 46
SYS_openat = 56
SYS_close = 57
SYS_getdents64 = 61
SYS_lseek = 62
SYS_read = 63
SYS_write = 64
SYS_pread64 = 67
SYS_pwrite64 = 68
SYS_fstat = 80
SYS_sync = 81
SYS_fsync = 82
SYS_exit_group = 94
SYS_nanosleep = 101
SYS_reboot = 142
SYS_clone = 220
SYS_execve = 221

AT_FDCWD = -100
O_RDONLY = 0
O_WRONLY = 1
O_RDWR = 2
O_ACCMODE = 3
O_CREAT = 0x40
O_TRUNC = 0x200

MS_RDONLY = 1
MS_REMOUNT = 32
MS_BIND = 4096

ENOENT = 2
EIO = 5
EBADF = 9
EACCES = 13
EFAULT = 14
EBUSY = 16
EEXIST = 17
ENODEV = 19
ENOTDIR = 20
EINVAL = 22
EROFS = 30
ENOSYS = 38


class PowerCutAbort(RuntimeError):
    """Raised intentionally during fault-injection tests to simulate battery pull."""


class GuestFileError(OSError):
    """A filesystem argument rejected with a guest Linux errno."""


@dataclass
class OpenFile:
    host_path: Path
    root: Path
    guest_path: str
    flags: int
    offset: int = 0


@dataclass
class ChildSnapshot:
    pid: int
    regs: dict[int, int]
    mem_regions: list[tuple[int, bytes]]


@dataclass
class SandboxResult:
    outcome: str  # "execve" | "reboot" | "exit" | "power_cut"
    exit_code: int | None = None
    exec_path: str | None = None
    exec_argv: list[str] = field(default_factory=list)
    exec_envp: list[str] = field(default_factory=list)
    reboot_cmd: int | None = None
    mount_calls: list[tuple] = field(default_factory=list)
    umount_calls: list[str] = field(default_factory=list)
    bind_mounts: dict[str, str] = field(default_factory=dict)
    child_runs: list["SandboxResult"] = field(default_factory=list)
    flash_writes: list[str] = field(default_factory=list)
    usr_ro_final: bool = True
    nanosleeps: list[int] = field(default_factory=list)
    sd_mounted: bool = False


class Arm64ShimSandbox:
    STACK_BASE = 0x7FFFFFE0000
    STACK_SIZE = 0x20000  # 128 KiB
    DATA_BASE_FALLBACK = 0x400000

    def __init__(
        self,
        elf_path: Path,
        root_dir: Path,
        sd_root_dir: Path | None = None,
        sd_dev: str = "/dev/mmca2",
        sd_fstype: str = "ext2",
        fail_after_target_pwrite: int | None = None,
        usr_ro_remount_busy_attempts: int = 0,
        fail_state_rename: bool = False,
    ):
        self.elf_path = elf_path
        self.root_dir = root_dir.resolve()
        self.sd_root_dir = sd_root_dir.resolve() if sd_root_dir is not None else None
        if Path("/") in (self.root_dir, self.sd_root_dir):
            raise ValueError("Host filesystem root cannot be used as sandbox storage")
        self.sd_dev = sd_dev
        self.sd_fstype = sd_fstype
        self.fail_after_target_pwrite = fail_after_target_pwrite

        self.usr_ro_remount_busy_attempts = usr_ro_remount_busy_attempts
        self.fail_state_rename = fail_state_rename
        self.usr_mount_flags = MS_RDONLY | 16 | 1024
        self.usr_ro = True
        self.sd_mounted = False
        self.fds: dict[int, OpenFile] = {}
        self.next_fd = 10
        self.next_pid = 200
        self.target_pwrite_count = 0

        self.mount_calls: list[tuple] = []
        self.umount_calls: list[str] = []
        self.bind_mounts: dict[str, str] = {}
        self.flash_writes: list[str] = []
        self.nanosleeps: list[int] = []
        self.pending_children: list[ChildSnapshot] = []
        self.writable_ranges: list[tuple[int, int]] = []

        self._outcome = "running"
        self._exit_code: int | None = None
        self._exec_path: str | None = None
        self._exec_argv: list[str] = []
        self._exec_envp: list[str] = []
        self._reboot_cmd: int | None = None
        self._power_cut = False

    def _read_cstr(self, uc: Uc, addr: int, max_len: int = 512) -> str:
        if addr == 0:
            return ""
        out = bytearray()
        for i in range(max_len):
            b = uc.mem_read(addr + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("utf-8", errors="replace")

    def _read_str_array(self, uc: Uc, arr_addr: int, max_items: int = 64) -> list[str]:
        if arr_addr == 0:
            return []
        res = []
        for i in range(max_items):
            ptr = struct.unpack("<Q", uc.mem_read(arr_addr + i * 8, 8))[0]
            if ptr == 0:
                break
            res.append(self._read_cstr(uc, ptr))
        return res

    def _checked_path(self, base: Path, path: Path) -> Path:
        """Validate the provided exclusive fixture tree without following guest links."""
        if not path.is_relative_to(base) or base.is_symlink():
            raise GuestFileError(EACCES, "Outside sandbox storage")
        current = base
        for part in path.relative_to(base).parts:
            current /= part
            if part == ".." or current.is_symlink():
                raise GuestFileError(EACCES, "Unsafe sandbox path component")
        return current

    def _guest_path(self, cam_path: str, dirfd: int) -> str:
        if not cam_path:
            raise GuestFileError(ENOENT, "Empty sandbox path")
        if ".." in cam_path.split("/"):
            raise GuestFileError(EACCES, "Parent traversal is outside the fixture contract")
        if not cam_path.startswith("/") and (dirfd & 0xFFFFFFFF) != (AT_FDCWD & 0xFFFFFFFF):
            opened = self.fds.get(dirfd)
            if opened is None:
                raise GuestFileError(EBADF, "Unknown directory descriptor")
            if not self._checked_path(opened.root, opened.host_path).is_dir():
                raise GuestFileError(ENOTDIR, "Relative lookup requires a directory")
            cam_path = opened.guest_path + "/" + cam_path
        return os.path.normpath("/" + cam_path.lstrip("/"))

    def _resolve_host_path(self, cam_path: str, dirfd: int = AT_FDCWD) -> tuple[Path, Path, str]:
        guest = self._guest_path(cam_path, dirfd)
        sd_mount = "/tmp/a7c2_sd"
        if (self.sd_mounted and self.sd_root_dir is not None
                and (guest == sd_mount or guest.startswith(sd_mount + "/"))):
            base, relative = self.sd_root_dir, guest[len(sd_mount):].lstrip("/")
        else:
            base, relative = self.root_dir, guest.lstrip("/")
        return self._checked_path(base, base / relative), base, guest

    def _write_path(self, path: Path, root: Path, guest_path: str) -> None:
        if root == self.sd_root_dir or (guest_path.startswith("/usr/") and self.usr_ro):
            raise GuestFileError(EROFS, "Sandbox mount is read-only")
        if path.exists() and path.is_file() and path.stat().st_nlink != 1:
            raise GuestFileError(EACCES, "Shared host files are read-only in the sandbox")

    def _fd_path(self, fd: int, *, read: bool = False, write: bool = False) -> tuple[OpenFile, Path]:
        opened = self.fds.get(fd)
        if (opened is None or (read and opened.flags & O_ACCMODE == O_WRONLY)
                or (write and opened.flags & O_ACCMODE == O_RDONLY)):
            raise GuestFileError(EBADF, "Invalid descriptor access mode")
        path = self._checked_path(opened.root, opened.host_path)
        if path.exists() and not (path.is_file() or path.is_dir()):
            raise GuestFileError(EACCES, "Unsupported fixture file type")
        if write:
            self._write_path(path, opened.root, opened.guest_path)
        return opened, path

    def _is_flash_path(self, cam_path: str) -> bool:
        norm = os.path.normpath(cam_path)
        return (
            norm.startswith("/setting/")
            or norm.startswith("/usr/")
            or norm.startswith("/system/")
            or norm.startswith("/cp/")
        )

    def _capture_regs(self, uc: Uc) -> dict[int, int]:
        from unicorn import arm64_const as c

        reg_ids = [getattr(c, f"UC_ARM64_REG_X{i}") for i in range(29)] + [
            UC_ARM64_REG_X29,
            UC_ARM64_REG_X30,
            UC_ARM64_REG_SP,
            UC_ARM64_REG_PC,
            UC_ARM64_REG_NZCV,
        ]
        return {rid: uc.reg_read(rid) for rid in reg_ids}

    def _restore_regs(self, uc: Uc, regs: dict[int, int]) -> None:
        for rid, val in regs.items():
            uc.reg_write(rid, val)

    def _handle_intr(self, uc: Uc, intno: int, _user_data) -> None:
        if intno != 2:  # Not SVC
            uc.emu_stop()
            raise RuntimeError(f"Unexpected ARM64 interrupt intno={intno} at PC=0x{uc.reg_read(UC_ARM64_REG_PC):x}")

        nr = uc.reg_read(UC_ARM64_REG_X8)
        a0 = uc.reg_read(UC_ARM64_REG_X0)
        a1 = uc.reg_read(UC_ARM64_REG_X1)
        a2 = uc.reg_read(UC_ARM64_REG_X2)
        a3 = uc.reg_read(UC_ARM64_REG_X3)
        a4 = uc.reg_read(UC_ARM64_REG_X4)

        ret = -ENOSYS
        try:
            if nr == SYS_openat:
                cam_path = self._read_cstr(uc, a1)
                flags = a2
                host_p, root, guest = self._resolve_host_path(cam_path, a0)
                access = flags & O_ACCMODE
                if access == O_ACCMODE or (access == O_RDONLY and flags & O_TRUNC):
                    raise GuestFileError(EINVAL, "Invalid sandbox access flags")
                is_write = access in (O_WRONLY, O_RDWR) or bool(flags & (O_CREAT | O_TRUNC))
                if is_write or guest == "/proc/mounts":
                    self._write_path(host_p, root, guest)
                if host_p.exists() and not (host_p.is_file() or host_p.is_dir()):
                    raise GuestFileError(EACCES, "Unsupported fixture file type")
                if guest == "/proc/mounts":
                    opts = ["ro" if self.usr_ro else "rw"]
                    opts.extend(name for bit, name in ((16, "sync"), (1024, "noatime"))
                                if self.usr_mount_flags & bit)
                    host_p.parent.mkdir(parents=True, exist_ok=True)
                    host_p.write_text(f"/dev/mock /usr ext2 {','.join(opts)},errors=continue 0 0\n")
                if not host_p.exists() and not (flags & O_CREAT):
                    ret = -ENOENT
                elif host_p.is_dir() and is_write:
                    ret = -EINVAL
                else:
                    if flags & O_CREAT:
                        host_p.parent.mkdir(parents=True, exist_ok=True)
                        if not host_p.exists():
                            host_p.write_bytes(b"")
                    if flags & O_TRUNC:
                        host_p.write_bytes(b"")
                    fd = self.next_fd
                    self.next_fd += 1
                    self.fds[fd] = OpenFile(host_p, root, guest, flags)
                    ret = fd

            elif nr == SYS_close:
                if a0 in self.fds:
                    del self.fds[a0]
                    ret = 0
                else:
                    ret = -EBADF

            elif nr == SYS_fstat:
                _, path = self._fd_path(a0)
                st = path.stat()
                uc.mem_write(a1, struct.pack("<QQ", st.st_dev, st.st_ino) + bytes(112))
                ret = 0

            elif nr == SYS_lseek:
                of, path = self._fd_path(a0)
                soff = a1 if a1 < (1 << 63) else a1 - (1 << 64)
                if a2 == 0:  # SEEK_SET
                    new_off = soff
                elif a2 == 1:  # SEEK_CUR
                    new_off = of.offset + soff
                elif a2 == 2:  # SEEK_END
                    new_off = path.stat().st_size + soff
                else:
                    new_off = -EINVAL
                if new_off < 0:
                    ret = -EINVAL
                else:
                    of.offset = new_off
                    ret = new_off

            elif nr == SYS_read:
                of, path = self._fd_path(a0, read=True)
                with path.open("rb") as f:
                    f.seek(of.offset)
                    chunk = f.read(a2)
                uc.mem_write(a1, chunk)
                of.offset += len(chunk)
                ret = len(chunk)

            elif nr == SYS_getdents64:
                of, path = self._fd_path(a0, read=True)
                if not path.is_dir():
                    ret = -EBADF
                else:
                    names = sorted(p.name for p in path.iterdir())
                    out = bytearray()
                    idx = of.offset
                    while idx < len(names):
                        raw_name = names[idx].encode("utf-8") + b"\x00"
                        reclen = (19 + len(raw_name) + 7) & ~7
                        if len(out) + reclen > a2:
                            break
                        ent = struct.pack("<QqHB", idx + 1, idx + 1, reclen, 4) + raw_name
                        ent = ent.ljust(reclen, b"\x00")
                        out.extend(ent)
                        idx += 1
                    if out:
                        uc.mem_write(a1, bytes(out))
                    of.offset = idx
                    ret = len(out)

            elif nr == SYS_pread64:
                _, path = self._fd_path(a0, read=True)
                with path.open("rb") as f:
                    f.seek(a3)
                    chunk = f.read(a2)
                uc.mem_write(a1, chunk)
                ret = len(chunk)

            elif nr == SYS_write:
                of, path = self._fd_path(a0, write=True)
                data = bytes(uc.mem_read(a1, a2))
                with path.open("r+b") as f:
                    f.seek(of.offset)
                    f.write(data)
                of.offset += len(data)
                self._record_flash_write(path)
                ret = len(data)

            elif nr == SYS_pwrite64:
                _, path = self._fd_path(a0, write=True)
                data = bytes(uc.mem_read(a1, a2))
                with path.open("r+b") as f:
                    f.seek(a3)
                    f.write(data)
                self._record_flash_write(path)
                if path.name not in ("state", "state.tmp") or path.parent.name != "a7c2_guard":
                    self.target_pwrite_count += 1
                    if (
                        self.fail_after_target_pwrite is not None
                        and self.target_pwrite_count >= self.fail_after_target_pwrite
                    ):
                        self._power_cut = True
                        self._outcome = "power_cut"
                        uc.emu_stop()
                        return
                ret = len(data)

            elif nr == SYS_ftruncate:
                _, path = self._fd_path(a0, write=True)
                with path.open("r+b") as f:
                    f.truncate(a1)
                self._record_flash_write(path)
                ret = 0

            elif nr in (SYS_fsync, SYS_sync):
                ret = 0

            elif nr == SYS_mkdirat:
                hp, root, guest = self._resolve_host_path(self._read_cstr(uc, a1), a0)
                self._write_path(hp, root, guest)
                hp.mkdir(parents=True, exist_ok=True)
                ret = 0

            elif nr == SYS_unlinkat:
                hp, root, guest = self._resolve_host_path(self._read_cstr(uc, a1), a0)
                self._write_path(hp, root, guest)
                if hp == root:
                    raise GuestFileError(EACCES, "Cannot remove sandbox storage root")
                if a2 & 0x200:  # AT_REMOVEDIR
                    if not hp.exists():
                        ret = -ENOENT
                    elif not hp.is_dir():
                        ret = -20  # ENOTDIR
                    elif any(hp.iterdir()):
                        ret = -39  # ENOTEMPTY
                    else:
                        hp.rmdir()
                        self._record_flash_write(hp)
                        ret = 0
                elif hp.exists():
                    hp.unlink()
                    self._record_flash_write(hp)
                    ret = 0
                else:
                    ret = -ENOENT

            elif nr == SYS_renameat:
                source, src_root, src_guest = self._resolve_host_path(self._read_cstr(uc, a1), a0)
                destination, dst_root, dst_guest = self._resolve_host_path(self._read_cstr(uc, a3), a2)
                self._write_path(source, src_root, src_guest)
                self._write_path(destination, dst_root, dst_guest)
                if source == src_root or destination == dst_root:
                    raise GuestFileError(EACCES, "Cannot replace sandbox storage root")
                if self.fail_state_rename and destination == self.root_dir / "setting/a7c2_guard/state":
                    ret = -EIO
                elif not source.exists():
                    ret = -ENOENT
                else:
                    os.replace(source, destination)
                    self._record_flash_write(destination)
                    ret = 0

            elif nr == SYS_mount:
                src = self._read_cstr(uc, a0) if a0 else None
                tgt = self._read_cstr(uc, a1)
                fstype = self._read_cstr(uc, a2) if a2 else None
                flags = a3
                self.mount_calls.append((src, tgt, fstype, flags))
                if (flags & MS_REMOUNT) and tgt == "/usr":
                    if flags & MS_RDONLY and self.usr_ro_remount_busy_attempts:
                        self.usr_ro_remount_busy_attempts -= 1
                        ret = -EBUSY
                    else:
                        self.usr_ro = bool(flags & MS_RDONLY)
                        self.usr_mount_flags = flags & ~MS_REMOUNT
                        ret = 0
                elif (flags & MS_BIND) and src:
                    self.bind_mounts[tgt] = src
                    ret = 0
                elif tgt == "/tmp/a7c2_sd":
                    if self.sd_root_dir is not None and src == self.sd_dev and fstype == self.sd_fstype:
                        self.sd_mounted = True
                        ret = 0
                    else:
                        ret = -ENODEV
                else:
                    ret = -EINVAL

            elif nr == SYS_umount2:
                tgt = self._read_cstr(uc, a0)
                self.umount_calls.append(tgt)
                if tgt == "/tmp/a7c2_sd":
                    self.sd_mounted = False
                self.bind_mounts.pop(tgt, None)
                ret = 0

            elif nr == SYS_nanosleep:
                sec = struct.unpack("<q", uc.mem_read(a0, 8))[0]
                self.nanosleeps.append(sec)
                ret = 0

            elif nr == SYS_clone:
                cpid = self.next_pid
                self.next_pid += 1
                regs = self._capture_regs(uc)
                mem = [(base, bytes(uc.mem_read(base, sz))) for base, sz in self.writable_ranges]
                self.pending_children.append(ChildSnapshot(pid=cpid, regs=regs, mem_regions=mem))
                ret = cpid

            elif nr == SYS_execve:
                self._outcome = "execve"
                self._exec_path = self._read_cstr(uc, a0)
                self._exec_argv = self._read_str_array(uc, a1)
                self._exec_envp = self._read_str_array(uc, a2)
                uc.emu_stop()
                return

            elif nr == SYS_reboot:
                self._outcome = "reboot"
                self._reboot_cmd = a2 & 0xFFFFFFFF
                uc.emu_stop()
                return

            elif nr == SYS_exit_group:
                self._outcome = "exit"
                self._exit_code = a0 if a0 < 0x80000000 else a0 - 0x100000000
                uc.emu_stop()
                return
        except GuestFileError as exc:
            ret = -exc.errno
        except Exception:
            ret = -EFAULT

        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    def _record_flash_write(self, host_path: Path) -> None:
        try:
            rel = "/" + str(host_path.relative_to(self.root_dir))
        except ValueError:
            rel = str(host_path)
        if self._is_flash_path(rel) and rel not in self.flash_writes:
            self.flash_writes.append(rel)

    def _load_elf_and_stack(self, uc: Uc, argv: list[str], envp: list[str]) -> int:
        # Enable FP/SIMD in CPACR_EL1
        cpacr = uc.reg_read(UC_ARM64_REG_CPACR_EL1)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, cpacr | (0x3 << 20))

        elf_bytes = self.elf_path.read_bytes()
        with self.elf_path.open("rb") as f:
            elf = ELFFile(f)
            entry = elf["e_entry"]
            for seg in elf.iter_segments():
                if seg["p_type"] != "PT_LOAD":
                    continue
                vaddr = seg["p_vaddr"]
                memsz = seg["p_memsz"]
                filesz = seg["p_filesz"]
                off = seg["p_offset"]
                pg_start = vaddr & ~0xFFF
                pg_end = (vaddr + memsz + 0xFFF) & ~0xFFF
                map_sz = pg_end - pg_start
                uc.mem_map(pg_start, map_sz, UC_PROT_ALL)
                uc.mem_write(pg_start, b"\x00" * map_sz)
                uc.mem_write(vaddr, elf_bytes[off : off + filesz])
                if seg["p_flags"] & 2:  # PF_W
                    self.writable_ranges.append((pg_start, map_sz))

        uc.mem_map(self.STACK_BASE, self.STACK_SIZE, UC_PROT_ALL)
        uc.mem_write(self.STACK_BASE, b"\x00" * self.STACK_SIZE)
        self.writable_ranges.append((self.STACK_BASE, self.STACK_SIZE))

        # Populate initial AArch64 stack: [argc, argv..., 0, envp..., 0] + string area
        sp_cursor = self.STACK_BASE + self.STACK_SIZE - 16
        env_ptrs = []
        for e in envp:
            b = e.encode("utf-8") + b"\x00"
            sp_cursor -= len(b)
            uc.mem_write(sp_cursor, b)
            env_ptrs.append(sp_cursor)

        arg_ptrs = []
        for a in argv:
            b = a.encode("utf-8") + b"\x00"
            sp_cursor -= len(b)
            uc.mem_write(sp_cursor, b)
            arg_ptrs.append(sp_cursor)

        words = [len(arg_ptrs)] + arg_ptrs + [0] + env_ptrs + [0]
        sp_cursor = (sp_cursor - len(words) * 8) & ~15
        uc.mem_write(sp_cursor, struct.pack(f"<{len(words)}Q", *words))
        uc.reg_write(UC_ARM64_REG_SP, sp_cursor)
        uc.reg_write(UC_ARM64_REG_PC, entry)
        return entry

    def run(
        self,
        argv: list[str] | None = None,
        envp: list[str] | None = None,
        run_children: bool = True,
        max_insns: int = 50_000_000,
    ) -> SandboxResult:
        argv = argv or ["/usr/bin/bootin.elf"]
        envp = envp or ["PATH=/sbin:/bin:/usr/sbin:/usr/bin"]

        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        entry = self._load_elf_and_stack(uc, argv, envp)
        uc.hook_add(UC_HOOK_INTR, self._handle_intr)

        uc.emu_start(entry, 0, count=max_insns)

        parent_res = SandboxResult(
            outcome=self._outcome,
            exit_code=self._exit_code,
            exec_path=self._exec_path,
            exec_argv=list(self._exec_argv),
            exec_envp=list(self._exec_envp),
            reboot_cmd=self._reboot_cmd,
            mount_calls=list(self.mount_calls),
            umount_calls=list(self.umount_calls),
            bind_mounts=dict(self.bind_mounts),
            flash_writes=list(self.flash_writes),
            usr_ro_final=self.usr_ro,
            nanosleeps=list(self.nanosleeps),
            sd_mounted=self.sd_mounted,
        )

        if run_children and not self._power_cut:
            while self.pending_children:
                child = self.pending_children.pop(0)
                self._outcome = "running"
                self._exit_code = None
                self._exec_path = None
                self._exec_argv = []
                self._exec_envp = []
                self._reboot_cmd = None
                for base, blob in child.mem_regions:
                    uc.mem_write(base, blob)
                self._restore_regs(uc, child.regs)
                uc.reg_write(UC_ARM64_REG_X0, 0)  # clone returns 0 in child
                pc = uc.reg_read(UC_ARM64_REG_PC)
                uc.emu_start(pc, 0, count=max_insns)
                parent_res.child_runs.append(
                    SandboxResult(
                        outcome=self._outcome,
                        exit_code=self._exit_code,
                        exec_path=self._exec_path,
                        exec_argv=list(self._exec_argv),
                        exec_envp=list(self._exec_envp),
                        reboot_cmd=self._reboot_cmd,
                        flash_writes=list(self.flash_writes),
                        nanosleeps=list(self.nanosleeps),
                    )
                )

        # Clean up open host descriptors
        self.fds.clear()
        return parent_res
