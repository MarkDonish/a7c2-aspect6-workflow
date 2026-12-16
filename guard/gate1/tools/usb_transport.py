#!/usr/bin/env python3
"""Gate 1 host diagnostics, storage checks and legacy Sony A7C II transport.

Safety invariants:
- CAMERA_WRITE_ENABLED is permanently hardcoded to False.
- Zero general file write, cp_write, ap_write, or backup write methods exist.
- Staging is strictly allowlisted to Gate 1 temporary filenames inside /tmp/jiritsu/,
  gated on absence of /etc/ld.so.preload, /tmp/jbusy, and target file, and capped at
  <= 65,536 bytes per session.
- USB libraries (pyusb) and vendored pmca are lazily imported ONLY inside live USB paths.
- Raw camera serial bytes/hex are NEVER persisted, logged, or returned.
"""
from __future__ import annotations

from ctypes.util import find_library as system_find_library
import hashlib
from importlib.machinery import PathFinder
import json
import math
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import time
from typing import Any, Callable

CAMERA_WRITE_ENABLED = False
WORKSPACE = Path(__file__).resolve().parents[3]

MODEL = "ILCE-7CM2"
SONY_VENDOR_ID = 0x054C
PID_MSC = 0x0E8A
PID_SENSER = 0x0336

STABLE_SECONDS = 3.0
STABLE_TIMEOUT = 20.0
NORMAL_RETURN_SECONDS = 60.0
SERVICE_COOLDOWN = 30.0
SERVICE_ATTEMPTS = 3
SERVICE_WAIT = 20.0

MSC_PROMPT = "若相机屏幕询问 USB 连接方式，请选择第 2 项「影像传输（MSC）」。"
WINDOWS_SENSER_DRIVER_HINT = (
    "Windows 下若服务模式设备 VID 054C / PID 0336 无法打开，请使用 Zadig 仅为 "
    "054C:0336 安装 WinUSB 或 libusbK 驱动（切勿替换普通 MSC 模式 054C:0E8A 的系统 USBSTOR 驱动）。"
)
WINDOWS_POWER_CYCLE_NOTE = (
    "Windows 提示：服务模式会话结束后相机可能停留在 USB 054C:096F；"
    "拔线并取出电池断电冷重启后即可恢复普通海量存储（MSC）模式。"
)

CP_READ_ALLOWLIST = frozenset({0x02A40001, 0x02A4000D})
GATE1_TEMP_ALLOWLIST = frozenset(
    {
        "libJit.so",
        "a7c2_gate1.nonce",
        "a7c2_gate1.report",
        "a7c2_gate1.tmp",
    }
)
MAX_STAGE_BUDGET_BYTES = 65536
JIRITSU_ERR_NOT_FOUND = 0x10000006

_BK4_HEADER_STRUCT = struct.Struct("<III4sIIIII")
_BK4_SUBSYS_STRUCT = struct.Struct("<HI")
_BK4_PROP_V4_STRUCT = struct.Struct("<HI")
_BK4_HEADER_SIZE = 0x100

_service_exit: float | None = None


def _libusb_lookup(host: str) -> dict[str, Any]:
    """Look for a library file without loading a DLL, a backend, or package code."""
    configured = os.environ.get("A7C2_LIBUSB_PATH")
    if configured:
        return {"available": Path(configured).expanduser().is_file(), "source": "A7C2_LIBUSB_PATH"}
    pattern = {"win32": "libusb-1.0.dll", "darwin": "libusb-1.0*.dylib", "linux": "libusb-1.0.so*"}
    package = PathFinder.find_spec("libusb_package")
    if package and host in pattern:
        for location in package.submodule_search_locations or ():
            if any(path.is_file() for path in Path(location).glob(pattern[host])):
                return {"available": True, "source": "libusb_package"}
    if host == sys.platform:
        name = "libusb-1.0.dll" if host == "win32" else "usb-1.0"
        if system_find_library(name):
            return {"available": True, "source": "system"}
    return {"available": False, "source": None}


def _vendored_pmca_dir() -> Path | None:
    root = WORKSPACE / ".vendor"
    for path in (root / "Sony-PMCA-RE", root):
        if (path / "pmca").is_dir():
            return path
    return None


def diagnose_host_environment(platform_name: str | None = None) -> dict:
    """Report local dependency discovery only. No imports of drivers or device queries."""
    host = platform_name or sys.platform
    vendor = os.environ.get("A7C2_PMCA_PATH")
    vendored_dir = _vendored_pmca_dir()
    directory = Path(vendor).expanduser() if vendor else vendored_dir
    pmca = PathFinder.find_spec("pmca", [str(directory)] if directory else None)
    pin = os.environ.get("A7C2_PINNED_SERIAL_SHA256", "")
    if not pin:
        pin_status = "unset"
    elif pin == "0" * 64:
        pin_status = "zero_placeholder"
    else:
        pin_status = "configured" if re.fullmatch(r"[0-9A-Fa-f]{64}", pin) else "invalid"
    guidance = {
        "darwin": "macOS 离线预检无需连接相机；联机只读备份需要 libusb 与可导入的 pmca。",
        "win32": (
            "Windows 离线预检无需 Zadig；联机只读备份优先使用系统 USBSTOR MSC 通道访问 054C:0E8A，"
            "并在进入服务模式 054C:0336 时需要为 054C:0336 绑定 WinUSB/libusbK（切勿替换 054C:0E8A 驱动）。"
            + WINDOWS_POWER_CYCLE_NOTE
        ),
        "linux": "Linux 离线预检无需 USB 设备权限；联机需为 054C:0E8A 与 054C:0336 配置 udev 读写权限。",
    }
    return {
        "platform": host,
        "os": {"darwin": "macOS", "win32": "Windows", "linux": "Linux"}.get(host, host),
        "python": sys.version.split()[0],
        "camera_write_enabled": CAMERA_WRITE_ENABLED,
        "usb_enumerated": False,
        "pyusb": PathFinder.find_spec("usb") is not None,
        "libusb": _libusb_lookup(host),
        "pmca": {"path_configured": bool(vendor),
                 "vendored_detected": bool(vendored_dir),
                 "importable": bool(pmca and pmca.submodule_search_locations)},
        "pinned_serial_sha256": pin_status,
        "tools": {name: shutil.which(name) is not None for name in ("zig", "qemu-system-aarch64", "dtc")},
        "ziglang": PathFinder.find_spec("ziglang") is not None,
        "driver_guidance": guidance.get(host, "离线预检无需连接相机。"),
    }


def _ensure_vendor_on_path() -> None:
    configured = os.environ.get("A7C2_PMCA_PATH")
    vendor = Path(configured).expanduser() if configured else _vendored_pmca_dir()
    if vendor is None:
        return  # Use the installed package.
    if not (vendor / "pmca").is_dir():
        raise ValueError("Expected a directory containing the pmca package")
    entry = str(vendor.resolve())
    if entry in sys.path:
        sys.path.remove(entry)
    sys.path.insert(0, entry)


def get_libusb_backend():
    """Lazily resolve libusb from a configured file, package or platform lookup."""
    import usb.backend.libusb1

    configured = os.environ.get("A7C2_LIBUSB_PATH")
    if configured:
        library = Path(configured).expanduser().resolve(strict=True)
        if not library.is_file():
            raise ValueError(f"Expected a libusb file: {library}")
        find_library = lambda _name: str(library)
    else:
        try:
            import libusb_package
        except ImportError:
            find_library = system_find_library
        else:
            find_library = lambda name: libusb_package.find_library(name) or system_find_library(name)

    backend = usb.backend.libusb1.get_backend(find_library=find_library)
    if backend is None:
        raise RuntimeError(
            "找不到 libusb 程式库；请安装 libusb-package 或设置 A7C2_LIBUSB_PATH"
        )
    return backend


_WINDOWS_MSC_ID = (
    r"^(?:USB\\VID_054C&PID_0E8A(?:&[A-Z0-9_]+)*|"
    r"USBSTOR\\DISK&VEN_SONY_*&PROD_(?:ILCE-7CM2|A7C_II)_*(?:&REV_[A-Z0-9._]+)?)$"
)

# Strip the instance-specific suffix before serializing the disk inventory.
_WINDOWS_MEDIA_QUERY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$disks = Get-CimInstance -ClassName Win32_DiskDrive -Filter "InterfaceType = 'USB'"
$rows = @(foreach ($disk in $disks) {
    $id = ($disk.PNPDeviceID -split '\\', 3)[0..1] -join '\'
    if ($id -notmatch '__MSC_ID__') { continue }
    $parts = Get-CimAssociatedInstance -InputObject $disk -Association Win32_DiskDriveToDiskPartition -ResultClassName Win32_DiskPartition
    $letters = @(foreach ($part in $parts) {
        Get-CimAssociatedInstance -InputObject $part -Association Win32_LogicalDiskToPartition -ResultClassName Win32_LogicalDisk |
            Select-Object -ExpandProperty DeviceID
    })
    [pscustomobject]@{ PNPDeviceID = $id; DeviceID = $disk.DeviceID; DriveLetters = $letters }
})
ConvertTo-Json -InputObject $rows -Compress -Depth 4
""".replace("__MSC_ID__", _WINDOWS_MSC_ID)


def windows_camera_media() -> dict[str, Any]:
    """Inventory one ordinary Windows MSC disk. Never return a PnP instance identifier."""
    if sys.platform != "win32":
        raise RuntimeError("相机存储卷查询仅适用于 Windows。")
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    shell = system_root / "System32/WindowsPowerShell/v1.0/powershell.exe"
    try:
        result = subprocess.run(
            [str(shell), "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_MEDIA_QUERY],
            capture_output=True, timeout=30,
        )
        if result.returncode:
            raise RuntimeError("Windows 无法读取相机存储卷信息，请检查系统存储服务。")
        rows = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise RuntimeError("Windows 存储查询失败或超时，无法确认相机磁盘。") from None
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise RuntimeError("需要且只能有一块可确认的 A7C II 相机磁盘。")
    row = rows[0]
    pnp = row.get("PNPDeviceID")
    disk = row.get("DeviceID")
    letters = row.get("DriveLetters")
    if not isinstance(pnp, str) or not re.fullmatch(
        _WINDOWS_MSC_ID, "\\".join(pnp.split("\\", 2)[:2]), re.IGNORECASE | re.ASCII
    ):
        raise RuntimeError("无法验证 Sony A7C II 磁盘身份。")
    if not isinstance(disk, str) or not re.fullmatch(r"\\\\\.\\PHYSICALDRIVE[0-9]+", disk, re.I):
        raise RuntimeError("Windows 物理磁盘标识无效。")
    if not isinstance(letters, list) or not all(
        isinstance(letter, str) and re.fullmatch("[A-Za-z]:", letter) for letter in letters
    ):
        raise RuntimeError("Windows 盘符列表无效。")
    return {"device_id": disk.upper(), "drive_letters": sorted({v.upper() for v in letters})}


def unmount_camera_windows() -> dict[str, Any]:
    """Check for assigned letters conservatively. Never force a dismount or eject a disk."""
    media = windows_camera_media()
    if media["drive_letters"]:
        drives = "、".join(media["drive_letters"])
        raise RuntimeError(
            f"相机卷 {drives} 仍有盘符，无法确认已释放。请关闭资源管理器及使用存储卡的应用，"
            "在系统中确认存储卷状态。本程序未卸载或弹出磁盘。"
        )
    return {"unmounted": [], "camera_firmware_written": False}


def find_windows_msc_driver() -> Any | None:
    """Open Sony MSC (054C:0E8A) via Windows native USBSTOR pass-through when pmca's MscDriver is available.

    Returns None when native MSC pass-through is unavailable so callers can fall back to libusb/WinUSB.
    """
    if sys.platform != "win32":
        return None
    _ensure_vendor_on_path()
    try:
        from pmca.usb.driver.windows.msc import MscDriver
    except ImportError:
        return None

    media = windows_camera_media()
    letters = media.get("drive_letters") or []
    if not letters:
        return None

    last_err: Exception | None = None
    for letter in letters:
        drive_path = f"\\\\.\\{letter}"
        try:
            return MscDriver(drive_path)
        except Exception as exc:
            last_err = exc
    if last_err is not None:
        raise RuntimeError(
            f"Windows 原生 MSC 通道无法打开相机盘符 ({'、'.join(letters)})：{last_err}；"
            "请关闭资源管理器及使用存储卡的应用后重试。"
        ) from last_err
    return None


def prepare_camera_media() -> dict[str, Any]:
    """Use host-specific volume checks only when explicitly requested."""
    if sys.platform == "darwin":
        return unmount_camera()
    if sys.platform == "win32":
        return unmount_camera_windows()
    raise RuntimeError("此平台仅提供离线检查，不自动卸载存储卷。")


def registry_nodes(tree: Any):
    """Yield every IORegistry dictionary node in depth-first order."""
    if isinstance(tree, list):
        for item in tree:
            yield from registry_nodes(item)
    elif isinstance(tree, dict):
        yield tree
        yield from registry_nodes(tree.get("IORegistryEntryChildren", []))


def plist_command(*command: str) -> Any:
    """Execute a macOS command returning XML plist output."""
    result = subprocess.run(command, capture_output=True, timeout=30)
    if result.returncode:
        stdout = result.stdout.decode("utf-8", errors="replace")
        stderr = result.stderr.decode("utf-8", errors="replace")
        if stdout:
            print(stdout, flush=True)
        if stderr:
            print(stderr, file=sys.stderr, flush=True)
        raise RuntimeError(
            f"macOS command failed ({result.returncode}): {' '.join(command)}"
        )
    return plistlib.loads(result.stdout)


def camera_media() -> tuple[int, dict[str, dict[str, Any]]]:
    """Return registry ID and verified BSD disk map for the single connected MSC A7C II."""
    tree = plist_command("/usr/sbin/ioreg", "-p", "IOService", "-l", "-a")
    cameras = [
        node
        for node in registry_nodes(tree)
        if node.get("idVendor") == SONY_VENDOR_ID
        and node.get("idProduct") == PID_MSC
        and node.get("IOObjectClass") == "IOUSBHostDevice"
    ]
    if len(cameras) != 1:
        raise RuntimeError("请只连接一台海量存储模式的 A7C II，再准备 USB 连接。" + MSC_PROMPT)
    registry = cameras[0].get("IORegistryEntryID")
    if registry is None:
        raise RuntimeError("Missing camera USB registry identity")

    media: dict[str, dict[str, Any]] = {}
    for node in registry_nodes(cameras[0]):
        if node.get("IOObjectClass") != "IOMedia" or not node.get("BSD Name"):
            continue
        disk = node["BSD Name"]
        if not re.fullmatch(r"disk[0-9]+(?:s[0-9]+)*", disk):
            raise RuntimeError("Unexpected camera disk identifier: " + disk)
        info = plist_command("/usr/sbin/diskutil", "info", "-plist", "/dev/" + disk)
        if (
            info.get("DeviceIdentifier") != disk
            or info.get("Internal") is not False
            or info.get("BusProtocol") != "USB"
        ):
            raise RuntimeError("Camera disk external-USB identity check failed: " + disk)
        whole = info.get("WholeDisk") is True
        media[disk] = {
            "parent": disk if whole else info.get("ParentWholeDisk"),
            "whole": whole,
            "mount": info.get("MountPoint") or None,
        }
    for row in media.values():
        if row["parent"] not in media or not media[row["parent"]]["whole"]:
            raise RuntimeError("Camera disk parent is not a verified camera disk")
    return registry, media


def wait_for_stable_media() -> None:
    """Wait until the camera's USB storage subtree remains unchanged for STABLE_SECONDS."""
    deadline = time.monotonic() + STABLE_TIMEOUT
    previous = None
    stable_since = None
    while True:
        registry, media = camera_media()
        topology = (
            registry,
            tuple(
                sorted(
                    (disk, row["parent"], row["whole"]) for disk, row in media.items()
                )
            ),
        )
        now = time.monotonic()
        if topology != previous:
            previous, stable_since = topology, now
        elif stable_since is not None and now - stable_since >= STABLE_SECONDS:
            return
        if now >= deadline:
            raise RuntimeError(
                "相机磁盘尚未稳定，尚未接管 USB。" + MSC_PROMPT + "等存取灯停止后重试。"
            )
        time.sleep(0.5)


def unmount_camera() -> dict[str, Any]:
    """Perform non-forced diskutil unmountDisk on verified camera disks only."""
    wait_for_stable_media()
    registry, media = camera_media()
    unmounted: list[str] = []
    for disk in sorted(name for name, row in media.items() if row["whole"]):
        now, current = camera_media()
        if now != registry or set(current) != set(media):
            raise RuntimeError("相机或磁盘在卸载前发生变化，尚未接管 USB。请重新连接后重试。")
        print("正在卸载相机磁盘（不拔线）：" + disk, flush=True)
        result = subprocess.run(
            ["/usr/sbin/diskutil", "unmountDisk", "/dev/" + disk],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.stdout:
            print(result.stdout, flush=True)
        if result.stderr:
            print(result.stderr, file=sys.stderr, flush=True)
        if result.returncode:
            raise RuntimeError("无法卸载相机存储卷。请关闭照片、图像捕捉及使用存储卡的程序后重试。")
        unmounted.append(disk)

    now, current = camera_media()
    if (
        now != registry
        or set(current) != set(media)
        or any(row["mount"] for row in current.values())
    ):
        raise RuntimeError("相机存储卷未能全部卸载，尚未接管 USB。请关闭照片、图像捕捉及使用存储卡的程序后重试。")
    return {"unmounted": unmounted, "camera_firmware_written": False}


def claim_camera_interface(
    device: Any, interface_class: tuple[int, int, int] | None = None
) -> None:
    """Claim USB interface 0 cleanly via libusb on macOS, Linux, and Windows (WinUSB/libusbK)."""
    import usb.util

    detached = False
    try:
        if interface_class is not None:
            interface = device.get_active_configuration()[(0, 0)]
            found = (
                interface.bInterfaceClass,
                interface.bInterfaceSubClass,
                interface.bInterfaceProtocol,
            )
            if found != interface_class:
                raise RuntimeError(f"Unexpected camera USB interface: {found!r}")
        try:
            if device.is_kernel_driver_active(0):
                device.detach_kernel_driver(0)
                detached = True
        except NotImplementedError:
            # Expected on Windows libusb/WinUSB where kernel-driver detach is unsupported.
            pass
        try:
            usb.util.claim_interface(device, 0)
        except Exception as exc:
            if sys.platform == "win32":
                raise RuntimeError(
                    f"Windows 无法占用 USB 接口 0：{exc}。{WINDOWS_SENSER_DRIVER_HINT}"
                ) from exc
            raise
    except BaseException:
        try:
            if detached:
                try:
                    device.attach_kernel_driver(0)
                except NotImplementedError:
                    pass
        finally:
            usb.util.dispose_resources(device)
        raise


_WINDOWS_MSC_PRESENT = object()


def wait_normal_return(find: Callable[[], Any]) -> bool:
    """After exiting service mode, wait for the camera to return as MSC (054c:0e8a)."""
    import usb.core
    import usb.util

    print(
        f"服务模式已退出，等待普通 USB 连接（最多 {int(NORMAL_RETURN_SECONDS)} 秒）。"
        + MSC_PROMPT,
        flush=True,
    )
    deadline = time.monotonic() + NORMAL_RETURN_SECONDS
    last_error = None
    while True:
        try:
            device = find()
        except (RuntimeError, usb.core.USBError) as exc:
            detail = str(exc)
            if detail != last_error:
                print("等待普通 USB 重新枚举：" + detail, flush=True)
            last_error = detail
            device = None
        if device is not None:
            if device is not _WINDOWS_MSC_PRESENT:
                usb.util.dispose_resources(device)
            print("普通 USB 连接已恢复。", flush=True)
            return True
        if time.monotonic() >= deadline:
            print(
                f"{int(NORMAL_RETURN_SECONDS)} 秒内未恢复普通 USB 连接。下次操作前请在相机上选择「影像传输（MSC）」。",
                flush=True,
            )
            return False
        time.sleep(0.5)


class Bounded:
    """Time-bounded wrapper around pmca's libusb UsbBackend."""

    def __init__(self, device: Any, budget: float = 180.0):
        _ensure_vendor_on_path()
        from pmca.usb.driver.generic.libusb import UsbBackend

        if not math.isfinite(budget) or budget <= 0:
            raise ValueError("Transport budget must be finite and positive")
        self._inner = UsbBackend(device)
        self.dev = self._inner.dev
        self.budget = budget
        self.deadline = 0.0
        self.reset()

    def reset(self, *, deadline: float | None = None) -> None:
        self.deadline = time.monotonic() + self.budget
        if deadline is not None:
            if not math.isfinite(deadline):
                raise ValueError("Transport deadline must be finite")
            self.deadline = min(self.deadline, deadline)

    def timeout(self, t: int | None = None) -> int:
        left = int((self.deadline - time.monotonic()) * 1000)
        if left <= 0:
            raise TimeoutError("相机操作超出有界等待時間")
        return max(1, min(left, t or int(self.budget * 1000)))

    def clearHalt(self, ep: int) -> None:
        self._inner.clearHalt(ep)

    def getId(self) -> tuple[int, int]:
        return self._inner.getId()

    def getEndpoints(self):
        return self._inner.getEndpoints()

    def read(self, ep: int, length: int, timeout: int | None = None) -> bytes:
        return self._inner.read(ep, length, self.timeout(timeout))

    def write(self, ep: int, data: bytes) -> None:
        self.dev.default_timeout = self.timeout()
        self._inner.write(ep, data)

    def classInterfaceRequestOut(
        self, request: int, value: int, index: int, data: bytes = b""
    ) -> None:
        self.dev.default_timeout = self.timeout()
        self._inner.classInterfaceRequestOut(request, value, index, data)

    def vendorRequestOut(
        self, request: int, value: int, index: int, data: bytes = b""
    ) -> None:
        self.dev.default_timeout = self.timeout()
        self._inner.vendorRequestOut(request, value, index, data)


class SonySenserDevice:
    """Sony Senser exchange with bounded 1000 ms end-packet wait (from transport.py)."""

    END_PACKET_MS = 1000
    SenserMinSize = 0x200
    SenserChunkSize = 0x8000
    SenserMaxSize = 0x100000
    MAX_RESPONSE_BYTES = 256 * 1024 * 1024
    SenserPacketHeader = struct.Struct("<IHHBBBB")

    def __init__(self, driver: Any):
        self.driver = driver
        if hasattr(self.driver, "reset"):
            self.driver.reset()
        self._sequence = 1

    def _readAll(self, n: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < n:
            part = self.driver.read(n - len(chunks))
            if not part:
                raise RuntimeError("Unexpected EOF during Senser bulk read")
            chunks.extend(part)
        return bytes(chunks)

    def _end_packet(self) -> None:
        try:
            self.driver.read(self.SenserMinSize, timeout=self.END_PACKET_MS)
        except Exception as exc:
            if exc.__class__.__name__ == "GenericUsbException":
                try:
                    import usb.core

                    if isinstance(exc.__context__, usb.core.USBTimeoutError):
                        return
                except ImportError:
                    if isinstance(exc.__context__, TimeoutError):
                        return
            raise

    def sendSenserPacket(self, pFunc: int, data: bytes, oData: Any = None):
        while data != b"":
            header = self.SenserPacketHeader.pack(
                len(data), pFunc, self._sequence, 0, 0, 0, 0
            )
            self.driver.write(header + data[: self.SenserMaxSize])
            data = data[self.SenserMaxSize :]

        chunks = [] if oData is None else None
        min_size = 0 if self.driver.getId()[1] == PID_SENSER else self.SenserMinSize
        transferred = 0
        while True:
            l = max(min_size - self.SenserPacketHeader.size, 0)
            d = self.driver.read(self.SenserPacketHeader.size + l)
            if len(d) < self.SenserPacketHeader.size:
                raise RuntimeError("Truncated Senser response header")
            size, _resp_func, seq, _ver, _micon, _off_type, response = (
                self.SenserPacketHeader.unpack_from(d, 0)
            )
            if seq != self._sequence:
                raise RuntimeError("Wrong senser sequence")
            data_len = min(size, self.SenserMaxSize)
            if size > self.MAX_RESPONSE_BYTES - transferred:
                raise ValueError("Senser response exceeds the host byte budget")
            transferred += data_len
            first_payload = d[self.SenserPacketHeader.size :]
            if oData is None:
                chunks.append(first_payload)
            else:
                oData.write(first_payload)

            done = l
            chunk_len = self.SenserChunkSize - min_size
            while done < data_len:
                take = min(data_len - done, chunk_len)
                part = self._readAll(take)
                if oData is None:
                    chunks.append(part)
                else:
                    oData.write(part)
                done += take
                if not (take & (self.SenserMinSize - 1)):
                    self._end_packet()
                chunk_len = self.SenserChunkSize
            if size <= self.SenserMaxSize:
                break
        self._sequence += 1
        return response, (b"".join(chunks) if oData is None else None)


def _parse_single_bk4(buf: bytes) -> dict[str, Any]:
    if len(buf) < _BK4_HEADER_SIZE:
        raise ValueError("BK4 buffer shorter than header")
    (
        _magic,
        _cookie,
        _write_comp,
        revision,
        num_subsystems,
        num_properties,
        data_offset,
        data_size,
        checksum,
    ) = _BK4_HEADER_STRUCT.unpack_from(buf, 0)
    if revision != b"BK4\x00":
        raise ValueError("Invalid BK4 revision")
    total_size = data_offset + data_size
    if total_size > len(buf) or data_offset < _BK4_HEADER_SIZE:
        raise ValueError("Invalid BK4 total size")
    subsys_off = _BK4_HEADER_SIZE
    prop_off = subsys_off + num_subsystems * _BK4_SUBSYS_STRUCT.size
    if prop_off + num_properties * _BK4_PROP_V4_STRUCT.size > data_offset:
        raise ValueError("Invalid BK4 table offset")
    calc_sum = sum(bytearray(buf[:0x20] + buf[0x24:total_size]))
    if calc_sum != checksum:
        raise ValueError("BK4 checksum mismatch")

    props: dict[int, tuple[int, bytes]] = {}
    for i in range(num_subsystems):
        sub_count, sub_ptr = _BK4_SUBSYS_STRUCT.unpack_from(
            buf, subsys_off + i * _BK4_SUBSYS_STRUCT.size
        )
        if sub_ptr + sub_count > num_properties:
            raise ValueError("Invalid BK4 subsystem span")
        for j in range(sub_count):
            prop_id = (i << 16) | j
            attr, ptr = _BK4_PROP_V4_STRUCT.unpack_from(
                buf, prop_off + (sub_ptr + j) * _BK4_PROP_V4_STRUCT.size
            )
            if ptr == 0xFFFFFFFF:
                continue
            size = ptr >> 24
            max_size = size
            offset = ptr & 0xFFFFFF
            if offset < data_offset:
                raise ValueError("Invalid BK4 property offset")
            if size == 0xFF:
                if offset > total_size - 2:
                    raise ValueError("Truncated BK4 property length")
                (size,) = struct.unpack_from("<H", buf, offset)
                max_size = size
                offset += 2
            elif size == 0:
                if offset > total_size - 4:
                    raise ValueError("Truncated BK4 property length")
                size, max_size = struct.unpack_from("<HH", buf, offset)
                offset += 4
            if size > max_size or offset + max_size > total_size:
                raise ValueError("Invalid BK4 property length")
            props[prop_id] = (attr, buf[offset : offset + size])

    version = buf[0x40:0x60].split(b"\x00", 1)[0].decode("latin1")
    region = buf[0xC0:0xE0].split(b"\x00", 1)[0].decode("latin1")
    return {"props": props, "version": version, "region": region, "size": total_size}


def parse_bk4_identity(raw: bytes, model: str = MODEL) -> dict[str, Any]:
    """Check that both valid BK4 records agree on serial, version and region.

    Raw serial bytes and hex are NEVER returned, stored, or printed.
    """
    if model != MODEL:
        raise RuntimeError("只支持 " + MODEL)
    records = []
    for match in re.finditer(b"BK4\x00", raw):
        start = match.start() - 12
        if start < 0:
            continue
        try:
            records.append(_parse_single_bk4(raw[start:]))
        except ValueError:
            continue
    if len(records) != 2:
        raise ValueError(f"机身备份必须包含两份校验有效的 BK4，实际找到 {len(records)} 份")

    first, second = records
    first_serial = first["props"].get(0x00E70003)
    second_serial = second["props"].get(0x00E70003)
    if first_serial is None or second_serial is None or len(first_serial[1]) != 4 or len(second_serial[1]) != 4:
        raise RuntimeError("服务备份缺少四字节序列号属性 0x00e70003")
    version, region = first["version"], first["region"]
    if (first_serial[1], version, region) != (second_serial[1], second["version"], second["region"]):
        raise ValueError("两份 BK4 的机身身份字段不一致")

    return {
        "model": model,
        "serial_sha256": hashlib.sha256(first_serial[1].hex().encode("ascii")).hexdigest(),
        "bk4_count": 2,
        "version": version,
        "region": region,
    }


def _get_usb_device(pid: int) -> Any:
    import usb.core

    backend = get_libusb_backend()
    found = list(
        usb.core.find(
            find_all=True,
            idVendor=SONY_VENDOR_ID,
            idProduct=pid,
            backend=backend,
        )
    )
    if len(found) != 1:
        raise RuntimeError(
            f"需要且只能连接一台目标相机（USB {pid:04x}）；请确认大量存储模式及驱动"
        )
    if not list(found[0]):
        raise RuntimeError("无法读取 USB 配置")
    return found[0]


def _cool_down() -> None:
    if _service_exit is None:
        return
    left = SERVICE_COOLDOWN - (time.monotonic() - _service_exit)
    if left > 0:
        print(f"等待相机从上一次服务模式恢复（{round(left)} 秒）。", flush=True)
        time.sleep(left)


def _sony_pids() -> list[str]:
    import usb.core

    backend = get_libusb_backend()
    return [
        f"{d.idProduct:04x}"
        for d in usb.core.find(find_all=True, idVendor=SONY_VENDOR_ID, backend=backend)
    ]


def _wait_for_usb(pid: int, seconds: float, seen: list[str]) -> Any:
    deadline = time.monotonic() + seconds
    while True:
        for found in _sony_pids():
            if found not in seen:
                seen.append(found)
        try:
            return _get_usb_device(pid)
        except RuntimeError:
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.5)


def validate_camera_read_path(camera_path: str) -> str:
    """Validate an absolute POSIX path and map it into /tmp/jiritsu/ read semantics."""
    if not isinstance(camera_path, str) or not camera_path:
        raise ValueError("Camera path must be a non-empty string")
    if "\x00" in camera_path:
        raise ValueError("NUL byte rejected in camera path")
    if any(ord(ch) < 32 or ord(ch) >= 127 for ch in camera_path):
        raise ValueError(f"Non-ASCII or control character in path: {camera_path!r}")
    if not camera_path.startswith("/"):
        raise ValueError(f"Camera path must start with '/': {camera_path!r}")
    if camera_path != "/" and camera_path.endswith("/"):
        raise ValueError(f"Directory trailing slash not allowed: {camera_path!r}")
    parts = camera_path.split("/")
    if any(seg in (".", "..") for seg in parts):
        raise ValueError(f"Path traversal segment rejected: {camera_path!r}")
    if "//" in camera_path:
        raise ValueError(f"Duplicate slash rejected: {camera_path!r}")

    if camera_path.startswith("/tmp/jiritsu/") and len(camera_path) > len("/tmp/jiritsu/"):
        jiritsu_path = camera_path
    else:
        jiritsu_path = "/tmp/jiritsu/../.." + camera_path

    if len(jiritsu_path.encode("ascii")) > 510:
        raise ValueError(f"Mapped Jiritsu path exceeds 510 bytes: {jiritsu_path!r}")
    return jiritsu_path


def run_usb_stability_check(
    session, targets=("/usr/bin/bootin.elf", "/cp/cpapp-b.bin"), *,
    rounds: int = 3, max_read_seconds: float = 20.0,
) -> dict:
    """Compare repeated reads to the first round without staging anything."""
    if CAMERA_WRITE_ENABLED is not False:
        raise RuntimeError("CAMERA_WRITE_ENABLED must remain False")
    if type(rounds) is not int or rounds < 2:
        raise ValueError("rounds must be an integer >= 2")
    if (isinstance(max_read_seconds, bool) or not isinstance(max_read_seconds, (float, int))
            or not math.isfinite(max_read_seconds) or max_read_seconds <= 0):
        raise ValueError("max_read_seconds must be finite and positive")
    if targets is None or isinstance(targets, (str, bytes)):
        raise ValueError("targets must be a non-empty collection of camera paths")
    targets = tuple(targets)
    if not targets:
        raise ValueError("targets must not be empty")
    for target in targets:
        validate_camera_read_path(target)

    first = {}
    longest = dict.fromkeys(targets, 0.0)
    for number in range(1, rounds + 1):
        for target in targets:
            start = time.monotonic()
            data = session.read_path(target, missing=False)
            elapsed = time.monotonic() - start
            if elapsed > max_read_seconds:
                raise TimeoutError(f"USB read exceeded {max_read_seconds}s in round {number}: {target}")
            if not isinstance(data, (bytes, bytearray)):
                raise RuntimeError(f"Expected USB read bytes for {target}")
            if target not in first:
                first[target] = bytes(data)
            elif data != first[target]:
                raise RuntimeError(f"USB read mismatch in round {number}: {target}")
            longest[target] = max(longest[target], elapsed)
    return {"ok": True, "read_only": True, "rounds": rounds, "targets": {
        path: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
               "max_read_seconds": round(longest[path], 6)}
        for path, data in first.items()
    }}


class Gate1ReadOnlySession:
    """Strictly read-only (plus allowlisted Gate 1 /tmp/jiritsu staging) Sony Senser session."""

    def __init__(
        self,
        expected_identity: dict[str, Any] | None = None,
        media_released: bool = False,
        *,
        _test_channel: Any = None,
        _test_camera: Any = None,
    ):
        if CAMERA_WRITE_ENABLED is not False:
            raise RuntimeError("CAMERA_WRITE_ENABLED must remain False")
        self.expected_identity = expected_identity
        self.media_released = media_released
        self.healthy = True
        self.staged_bytes_total = 0
        self.dev = None
        self.backend = None
        self.auth = None
        self.channel = _test_channel
        self.camera = _test_camera
        self.identity: dict[str, Any] | None = None
        self.normal_usb_returned = True
        self.recovery_notice: str | None = None
        self._live_usb = False

    def __enter__(self) -> "Gate1ReadOnlySession":
        global _service_exit
        if self.channel is not None and self.camera is not None:
            return self

        import usb.util

        _ensure_vendor_on_path()
        from pmca.usb.driver.generic import GenericUsbDriver
        from pmca.usb.sony import SonySenserAuthDevice, SonySenserCamera

        for attempt in range(1, SERVICE_ATTEMPTS + 1):
            _cool_down()
            if sys.platform == "darwin" and (attempt > 1 or not self.media_released):
                unmount_camera()

            win_msc_driver = find_windows_msc_driver() if sys.platform == "win32" else None
            if win_msc_driver is not None:
                try:
                    auth = SonySenserAuthDevice(win_msc_driver)
                    auth.start()
                    auth.authenticate()
                finally:
                    close_fn = getattr(win_msc_driver, "close", None)
                    if callable(close_fn):
                        close_fn()
            else:
                dev = _get_usb_device(PID_MSC)
                try:
                    if sys.platform in ("darwin", "win32"):
                        claim_camera_interface(dev, interface_class=(8, 6, 0x50))
                    model = usb.util.get_string(dev, dev.iProduct) if dev.iProduct else None
                    if model != MODEL:
                        raise RuntimeError(f"只支持 {MODEL}；USB 型号不符 ({model!r})")
                    auth = SonySenserAuthDevice(GenericUsbDriver(Bounded(dev, 20.0)))
                    auth.start()
                    auth.authenticate()
                finally:
                    usb.util.dispose_resources(dev)

            seen: list[str] = []
            self.dev = _wait_for_usb(PID_SENSER, SERVICE_WAIT, seen)
            if self.dev is not None:
                break
            if "0336" in seen:
                extra = f" {WINDOWS_SENSER_DRIVER_HINT}" if sys.platform == "win32" else ""
                raise RuntimeError(
                    "服务身份 0336 已出现，但接口无法打开；请保留驱动与 USB 日志，不重新认证。"
                    + extra
                )
            print(
                f"认证后相机未进入服务模式（期间出现的 Sony USB 身份：{'、'.join(seen) or '无'}）。",
                flush=True,
            )
            if attempt == SERVICE_ATTEMPTS:
                extra = f" {WINDOWS_SENSER_DRIVER_HINT}" if sys.platform == "win32" else ""
                raise RuntimeError(
                    f"服务身份未出现；请确认驱动及连接状态（已尝试 {attempt} 次）" + extra
                )
            if _wait_for_usb(PID_MSC, 60.0, seen) is None:
                raise RuntimeError(
                    "服务身份未出现，相机也未回到普通 USB；请在相机选择「影像传输（MSC）」后重新连接"
                )
            _service_exit = time.monotonic()

        time.sleep(2.0)
        if sys.platform in ("darwin", "win32"):
            claim_camera_interface(self.dev)
        self.backend = Bounded(self.dev, 180.0)
        self.auth = SonySenserAuthDevice(GenericUsbDriver(self.backend))
        authenticated = False
        try:
            self.auth.start()
            self.auth.authenticate()
            authenticated = True
            self.channel = SonySenserDevice(self.auth.driver)
            self.camera = SonySenserCamera(self.channel)
            self._live_usb = True
            snapshot = self.get_backup_preset(preset=True)
            self.identity = parse_bk4_identity(snapshot, model=MODEL)
            if self.expected_identity:
                if (
                    self.identity["model"] != self.expected_identity.get("model")
                    or self.identity["serial_sha256"]
                    != self.expected_identity.get("serial_sha256")
                ):
                    raise RuntimeError("当前机身与预期机身摘要不符")
        except BaseException:
            try:
                if authenticated and self.healthy and self.auth is not None:
                    self.auth.stop()
                    _service_exit = time.monotonic()
            finally:
                usb.util.dispose_resources(self.dev)
            raise
        return self

    def __exit__(self, exc_type, _exc, _traceback) -> None:
        global _service_exit
        if not self._live_usb:
            return
        import usb.util

        stopped = False
        try:
            if self.healthy and self.auth is not None:
                if self.backend is not None:
                    self.backend.reset()
                self.auth.stop()
                stopped = True
        finally:
            if self.dev is not None:
                usb.util.dispose_resources(self.dev)

        returned = True
        if stopped and sys.platform == "darwin":
            import usb.core

            returned = wait_normal_return(
                lambda: usb.core.find(
                    idVendor=SONY_VENDOR_ID,
                    idProduct=PID_MSC,
                    backend=get_libusb_backend(),
                )
            )
        elif stopped and sys.platform == "win32":
            import usb.core

            def _find_win_msc():
                try:
                    media = windows_camera_media()
                    if media.get("device_id"):
                        return _WINDOWS_MSC_PRESENT
                except RuntimeError:
                    pass
                return usb.core.find(
                    idVendor=SONY_VENDOR_ID,
                    idProduct=PID_MSC,
                    backend=get_libusb_backend(),
                )

            returned = wait_normal_return(_find_win_msc)
        if stopped:
            _service_exit = time.monotonic()
        if not returned and exc_type is None:
            if sys.platform == "win32":
                self.normal_usb_returned = False
                self.recovery_notice = WINDOWS_POWER_CYCLE_NOTE
                print(WINDOWS_POWER_CYCLE_NOTE, flush=True)
                return
            raise RuntimeError("USB 未在期限内恢复普通连接，探针结果已保留")

    def call(self, method: Callable[..., Any], *args: Any, deadline: float | None = None) -> Any:
        if not self.healthy:
            raise RuntimeError("会话状态未知，已停止后续命令")
        if self.backend is not None:
            self.backend.reset(deadline=deadline)
        try:
            return method(*args)
        except BaseException:
            self.healthy = False
            raise

    def get_backup_preset(self, preset: bool = True) -> bytes:
        """Read-only BK4 preset (fromMemory=True) or saved (fromMemory=False) dump."""
        if self.camera is None:
            raise RuntimeError("Senser camera channel not initialized")
        return self.call(self.camera.getBackupPresetData, bool(preset))

    def cp_read(self, key: int) -> bytes:
        """Read-only CP parameter unit dump, strictly restricted to CP_READ_ALLOWLIST."""
        if key not in CP_READ_ALLOWLIST:
            raise ValueError(f"不允许读取此 CP 单元: 0x{key:08x}")
        if self.camera is None:
            raise RuntimeError("Senser camera channel not initialized")
        return self.call(
            self.camera._sendAdjustControlPacket,
            0x603,
            0x40,
            struct.pack("<II", key, 1),
        )

    def _jiritsu(
        self, cmd: int, data: bytes = b"", missing: bool = False, *, deadline: float | None = None,
    ) -> bytes | None:
        if cmd not in (15, 16, 17, 18):
            raise ValueError(f"不允许的 Jiritsu 命令: {cmd}")
        if self.channel is None:
            raise RuntimeError("Senser channel not initialized")
        response, out = self.call(
            self.channel.sendSenserPacket,
            0x40,
            struct.pack("<HH", 0x1001, cmd) + data,
            deadline=deadline,
        )
        if response or len(out) < 4:
            raise RuntimeError(f"Jiritsu 响应格式错误: response={response}, len={len(out)}")
        status = struct.unpack_from("<I", out, 0)[0]
        if missing and status == JIRITSU_ERR_NOT_FOUND:
            return None
        if status != 0:
            raise RuntimeError(f"Jiritsu 错误状态 0x{status:08x}")
        return out[4:]

    def _select_jiritsu(self, jiritsu_path: str, *, deadline: float | None = None) -> None:
        if not jiritsu_path.startswith("/tmp/jiritsu/") or "\x00" in jiritsu_path:
            raise ValueError(f"非法 Jiritsu 路径: {jiritsu_path!r}")
        encoded = jiritsu_path.encode("ascii")
        if len(encoded) > 510:
            raise ValueError(f"Jiritsu 路径过长: {len(encoded)}")
        self._jiritsu(15, b"\x00" + encoded + b"\x00", deadline=deadline)

    def read_path(
        self, camera_path: str, missing: bool = False, *, deadline: float | None = None,
    ) -> bytes | None:
        """Read an arbitrary camera path via Jiritsu cmd 15 + cmd 17 (read-only)."""
        jiritsu_path = validate_camera_read_path(camera_path)
        self._select_jiritsu(jiritsu_path, deadline=deadline)
        return self._jiritsu(17, b"\x00\xff\x00", missing=missing, deadline=deadline)

    def stage_gate1_temp(self, name: str, data: bytes) -> None:
        """Stage an allowlisted Gate 1 temporary file inside /tmp/jiritsu/ with safety gates."""
        if name not in GATE1_TEMP_ALLOWLIST:
            raise ValueError(f"禁止写入非白名单 Gate 1 临时文件: {name!r}")
        if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
            raise ValueError("临时文件数据必须为非空字节串")
        payload = bytes(data)
        if self.staged_bytes_total + len(payload) > MAX_STAGE_BUDGET_BYTES:
            raise RuntimeError(
                f"Gate 1 临时写入预算超限 ({self.staged_bytes_total + len(payload)} > {MAX_STAGE_BUDGET_BYTES})"
            )

        if self.read_path("/etc/ld.so.preload", missing=True) is not None:
            raise RuntimeError("检测到 /etc/ld.so.preload 存在，拒绝执行 Gate 1 写入")
        if self.read_path("/tmp/jbusy", missing=True) is not None:
            raise RuntimeError("检测到 /tmp/jbusy 存在，拒绝执行 Gate 1 写入")
        target = f"/tmp/jiritsu/{name}"
        if self.read_path(target, missing=True) is not None:
            raise RuntimeError(f"目标临时文件已存在，请先清理或核查: {target}")

        self.staged_bytes_total += len(payload)
        self._select_jiritsu(target)
        self._jiritsu(16, b"\x00\xff\x00" + payload)

    def delete_gate1_temp(self, name: str) -> None:
        """Delete an allowlisted Gate 1 temporary file inside /tmp/jiritsu/."""
        if name not in GATE1_TEMP_ALLOWLIST:
            raise ValueError(f"禁止删除非白名单 Gate 1 临时文件: {name!r}")
        self._select_jiritsu(f"/tmp/jiritsu/{name}")
        self._jiritsu(18, b"\x00\xff")


# The command-line tools import this file by bare name. Package imports must
# share their flags and cooldown state with that same module in either order.
if __package__ and __name__ in sys.modules:
    _flat = sys.modules.setdefault("usb_transport", sys.modules[__name__])
    if getattr(_flat, "__file__", None) == __file__:
        sys.modules[__name__] = _flat
