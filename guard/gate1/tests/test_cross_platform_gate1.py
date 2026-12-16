"""Offline Gate 1 checks. No attached device or installed camera driver is required."""
from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
from types import ModuleType, SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]
TOOLS = ROOT / "guard/gate1/tools"
STOCK = ROOT / "backups/stock_201_20261028/original"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import gate1_readonly_probe as probe  # noqa: E402
from aspect6.config.offline_paths import STRING_UXC_NAMES  # noqa: E402
from test_gate1_host_and_analyzer import StatefulMockSession  # noqa: E402


def test_clean_interpreter_imports_diagnostics_and_dry_run():
    # Install the checks before the first import, even when other tests ran first.
    code = """
import sys
sys.path[:0] = ['guard/gate1/tools', 'guard/m3/tools', 'aspect6/applier/tools']
forbidden = {'usb', 'pmca', 'libusb_package'}
class NoDeviceImports:
    def find_spec(self, fullname, *args):
        if fullname.split('.')[0] in forbidden:
            raise AssertionError(fullname)
sys.meta_path.insert(0, NoDeviceImports())
import usb_transport as transport
import gate1_macos_transport as legacy
import gate1_readonly_probe as probe
import gate2_live_m3 as gate2
import gate3_live_aspect6 as gate3
from guard.gate1.tools import gate1_macos_transport as package_legacy
from guard.gate1.tools import usb_transport as package_transport
assert legacy is transport is gate2.gmt is gate3.gmt
assert package_legacy is package_transport is transport
assert probe.Gate1ReadOnlySession is transport.Gate1ReadOnlySession
assert transport.CAMERA_WRITE_ENABLED is False
assert transport.MAX_STAGE_BUDGET_BYTES == 65536
for name in ('_ensure_vendor_on_path', '_get_usb_device', '_wait_for_usb', '_cool_down'):
    assert callable(getattr(legacy, name))
for platform in ('darwin', 'win32', 'linux'):
    transport.diagnose_host_environment(platform)
assert probe.run_dry_run() == 0
assert not (forbidden & sys.modules.keys())
"""
    subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, check=True, timeout=30)


@pytest.mark.parametrize("platform", ["darwin", "win32", "linux"])
def test_doctor_is_passive_and_redacts_settings(platform, monkeypatch, tmp_path):
    import usb_transport as transport

    def unexpected(*args, **kwargs):
        pytest.fail("Offline checks must not open devices, prepare media or load USB backends")

    for name in ("get_libusb_backend", "_get_usb_device", "camera_media", "windows_camera_media"):
        monkeypatch.setattr(transport, name, unexpected)
    monkeypatch.setenv("A7C2_PMCA_PATH", str(tmp_path / "missing"))
    monkeypatch.setenv("A7C2_LIBUSB_PATH", str(tmp_path / "missing.dll"))
    monkeypatch.setenv("A7C2_PINNED_SERIAL_SHA256", "0" * 64)
    before = list(sys.path)
    report = transport.diagnose_host_environment(platform)
    assert report["platform"] == platform and report["python"] == sys.version.split()[0]
    assert isinstance(report["pyusb"], bool)
    assert not report["libusb"]["available"]
    assert report["pmca"]["path_configured"] and not report["pmca"]["importable"]
    assert report["pinned_serial_sha256"] == "zero_placeholder"
    assert {"zig", "qemu-system-aarch64", "dtc"} <= report["tools"].keys()
    assert report["driver_guidance"]
    assert str(tmp_path) not in json.dumps(report)
    assert report["usb_enumerated"] is False and report["camera_write_enabled"] is False
    monkeypatch.setenv("A7C2_PINNED_SERIAL_SHA256", "a" * 64)
    configured = transport.diagnose_host_environment(platform)
    assert configured["pinned_serial_sha256"] == "configured"
    assert "a" * 64 not in json.dumps(configured)
    assert before == sys.path


@pytest.fixture
def windows_media(monkeypatch):
    import usb_transport as transport

    rows = [{
        "PNPDeviceID": r"USB\VID_054C&PID_0E8A\private-instance",
        "DeviceID": r"\\.\PHYSICALDRIVE3",
        "DriveLetters": ["g:", "F:"],
    }]

    def query(command, *, capture_output, timeout):
        assert capture_output and timeout == 30
        script = command[-1]
        for name in ("Get-CimInstance", "Win32_DiskDrive", "Win32_DiskPartition",
                     "Win32_LogicalDisk", "ConvertTo-Json"):
            assert name in script
        assert "eject" not in script.lower()
        raw = json.dumps(rows).encode("utf-8-sig")
        return subprocess.CompletedProcess(command, 0, raw, b"")

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(transport.subprocess, "run", query)
    return rows


@pytest.mark.parametrize("pnp_id", [
    r"USB\VID_054C&PID_0E8A\private-instance",
    r"USBSTOR\Disk&Ven_Sony&Prod_ILCE-7CM2_____&Rev_1.00\private-instance",
])
def test_windows_storage_inventory_and_mounted_refusal(windows_media, pnp_id):
    import usb_transport as transport

    windows_media[0]["PNPDeviceID"] = pnp_id
    result = transport.windows_camera_media()
    assert result == {"device_id": windows_media[0]["DeviceID"], "drive_letters": ["F:", "G:"]}
    with pytest.raises(RuntimeError, match="资源管理器") as exc:
        transport.prepare_camera_media()
    assert "private-instance" not in str(exc.value)
    windows_media[0]["DriveLetters"] = []
    assert transport.unmount_camera_windows()["camera_firmware_written"] is False


@pytest.mark.parametrize(("field", "value"), [
    ("PNPDeviceID", r"USB\VID_054C&PID_0E8AB\private-instance"),
    ("PNPDeviceID", r"USB\VID_0001&PID_0E8A\VID_054C&PID_0E8A"),
    ("PNPDeviceID", r"USBSTOR\DISK&VEN_SONY&PROD_OTHER"),
    ("DeviceID", r"\\.\C:"),
    ("DriveLetters", ["F:", "not-a-drive"]),
    ("DriveLetters", None),
])
def test_windows_rejects_unverified_media(windows_media, field, value):
    import usb_transport as transport

    windows_media[0][field] = value
    with pytest.raises(RuntimeError):
        transport.windows_camera_media()


def test_windows_rejects_zero_or_multiple_disks(windows_media):
    import usb_transport as transport

    windows_media.append({**windows_media[0], "DeviceID": r"\\.\PHYSICALDRIVE4"})
    with pytest.raises(RuntimeError):
        transport.windows_camera_media()
    windows_media.clear()
    with pytest.raises(RuntimeError):
        transport.windows_camera_media()


@pytest.mark.parametrize("failure", ["timeout", "returncode", "bad-json"])
def test_windows_query_failure_is_private(monkeypatch, failure):
    import usb_transport as transport

    def failed_query(command, **kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 30, output=b"private")
        return subprocess.CompletedProcess(command, int(failure == "returncode"), b"private", b"private")

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(transport.subprocess, "run", failed_query)
    with pytest.raises(RuntimeError, match="Windows") as exc:
        transport.windows_camera_media()
    assert "private" not in str(exc.value)


def test_windows_injected_session_and_normal_return_callback(monkeypatch):
    import usb_transport as transport

    monkeypatch.setattr(sys, "platform", "win32")
    camera = object()
    with transport.Gate1ReadOnlySession(_test_channel=object(), _test_camera=camera) as session:
        assert session.camera is camera
        assert not session._live_usb and not session.staged_bytes_total

    disposed = []
    fake_usb = ModuleType("usb")
    fake_usb.core = SimpleNamespace(USBError=OSError)
    fake_usb.util = SimpleNamespace(dispose_resources=disposed.append)
    for name, module in (("usb", fake_usb), ("usb.core", fake_usb.core), ("usb.util", fake_usb.util)):
        monkeypatch.setitem(sys.modules, name, module)
    device = object()
    assert transport.wait_normal_return(lambda: device)
    assert disposed == [device]


def test_canonical_paths_without_image(tmp_path, monkeypatch):
    absent = tmp_path / "absent"
    monkeypatch.setattr(probe, "NFLASHA15_PATH", absent)
    expected = sorted(f"/usr/share/app/{name}" for name in STRING_UXC_NAMES)
    assert len(expected) == 68
    assert probe.discover_bank5_uxc_paths() == expected
    assert probe.discover_bank5_uxc_paths(absent) == expected
    assert probe.discover_bank5_uxc_paths(verify_against_nflasha15=True) == expected
    assert probe.discover_bank5_uxc_paths(absent, "/") == [
        path.removeprefix("/usr") for path in expected
    ]


def test_image_check_rejects_same_count_with_wrong_names(monkeypatch):
    import analyze_live_baseline
    from contextlib import nullcontext

    paths = {f"/share/app/{name}": {"type": "file"} for name in STRING_UXC_NAMES}
    reader = SimpleNamespace(walk=lambda: paths)
    analyze_live_baseline._import_ext2_reader()
    monkeypatch.setattr(probe, "_import_ext2_reader", lambda: lambda path: nullcontext(reader))
    image = Path(__file__)
    monkeypatch.setattr(probe, "NFLASHA15_PATH", image)
    assert probe.discover_bank5_uxc_paths(image) == probe.discover_bank5_uxc_paths()
    del paths[sorted(paths)[0]]
    paths["/share/app/string_wrong_vertical.uxc"] = {"type": "file"}
    assert len(probe.discover_bank5_uxc_paths()) == 68
    with pytest.raises(RuntimeError, match="68"):
        probe.discover_bank5_uxc_paths(verify_against_nflasha15=True)
    with pytest.raises(RuntimeError, match="68"):
        probe.discover_bank5_uxc_paths(image)


def test_read_official_inputs_without_posix_open_flags(monkeypatch):
    import analyze_live_baseline as analyzer

    with monkeypatch.context() as patch:
        patch.delattr(os, "O_NOFOLLOW", raising=False)
        patch.delattr(os, "O_NONBLOCK", raising=False)
        with pytest.raises(ValueError, match="Unexpected input size"):
            analyzer.read_official_cp(Path(__file__))
        with pytest.raises(ValueError, match="regular input file"):
            analyzer.read_official_cp(STOCK)
        assert analyzer.read_official_cp(STOCK / "cpapp-b.bin") == (STOCK / "cpapp-b.bin").read_bytes()
        if analyzer.NFLASHA15_PATH.is_file():
            assert probe.discover_bank5_uxc_paths(analyzer.NFLASHA15_PATH) == probe.discover_bank5_uxc_paths()


def test_full_73_cli_compatibility():
    parser = probe._build_arg_parser()
    help_text = parser.format_help()
    assert "--full-73" in help_text and "macOS USB" not in help_text
    assert not parser.parse_args([]).include_large_binaries
    for flag in ("--full-73", "--include-large-binaries"):
        args = parser.parse_args([flag, "--official-dir", "官方目录"])
        assert args.include_large_binaries
        assert args.official_dir == Path("官方目录")


@pytest.mark.parametrize("missing", ["image", "cp"])
def test_partial_backup_skips_only_unavailable_checks(monkeypatch, tmp_path, missing):
    absent = tmp_path / "absent"
    monkeypatch.setattr(probe, "NFLASHA15_PATH", absent if missing == "image" else Path(__file__))
    monkeypatch.setattr(probe, "OFFICIAL_CP_PATH", absent if missing == "cp" else Path(__file__))
    files = {path: b"fixture" for path in probe.discover_bank5_uxc_paths()}
    files.update({"/setting/Backup.bin": b"bk", "/cp/cpapp-b.bin": b"cp", "/usr/bin/bootin.elf": b"boot"})
    session = StatefulMockSession(files=files, probe_report_hashes={})
    out = tmp_path / "partial"
    result = probe.run_gate1_session(session, out, skip_jit_probe=True)
    assert result["phase_c_baseline_diff"]["skipped"]
    assert "preflight" not in result and not list(out.glob("preflight_report.*"))
    assert (out / "gate1_manifest.json").is_file()


def test_official_directory_is_read_only(tmp_path):
    official = tmp_path / "official"
    with pytest.raises(ValueError, match="official-dir"):
        probe.run_gate1_session(object(), official / "output", official_dir=official)
    with pytest.raises(ValueError, match="official-dir"):
        probe.run_gate1_session(object(), tmp_path / "backup", official_dir=Path(__file__))
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("official", [None, STOCK], ids=["without-extracted", "official-dir"])
def test_stock_backup_without_extracted_inputs(monkeypatch, tmp_path, official):
    from aspect6.tools import preflight_baseline

    class StockSession(StatefulMockSession):
        def read_path(self, camera_path, **kwargs):
            name = PurePosixPath(camera_path).name
            if name in STRING_UXC_NAMES:
                assert camera_path == f"/usr/share/app/{name}"
                return (STOCK / "uxc" / name).read_bytes()
            if camera_path in probe.OFFICIAL_201_FILES:
                return (STOCK / name).read_bytes()
            return super().read_path(camera_path, **kwargs)

    absent = tmp_path / "missing"
    monkeypatch.setattr(probe, "NFLASHA15_PATH", absent / "nflasha15")
    monkeypatch.setattr(probe, "OFFICIAL_CP_PATH", absent / "cpapp-b.bin")
    monkeypatch.setenv("ASPECT6_OFFICIAL_TARGETS", str(absent))
    monkeypatch.setattr(probe, "analyze_live_baseline", lambda **kw: pytest.fail("missing inputs"))
    session = StockSession(files={"/setting/Backup.bin": b"fixture"}, probe_report_hashes={})
    out = tmp_path / "备份"
    manifest = probe.run_gate1_session(
        session, out, skip_jit_probe=True, include_large_binaries=True, official_dir=official
    )
    assert session.staged_bytes_total == 0
    assert manifest == json.loads((out / "gate1_manifest.json").read_text(encoding="utf-8"))
    assert manifest["phase_c_baseline_diff"] == {
        "skipped": True, "reason": "official_extracted_not_present"
    }
    assert manifest["camera_write_enabled"] is False
    assert manifest["phase_a_backups"]["uxc_count"] == 68
    assert set(manifest["phase_b_probe"]["large_binaries_pulled"]) == set(probe.LARGE_BINARY_TARGETS)
    report = json.loads((out / "preflight_report.json").read_text(encoding="utf-8"))
    assert report == preflight_baseline.run_preflight(out / "original", official_dir=official)
    assert report["target_count"] == 73 and report["conflicts"] == []
    assert report["classification"] == manifest["preflight"]["classification"] == "stock_201"
    assert manifest["preflight"]["target_count"] == 73
    assert manifest["preflight"]["conflict_count"] == 0
    assert "/usr/bin/bootin.elf" in report["core_hashes"]
    for side in ("ap", "cp"):
        assert report[side]["diff_spans"] == (None if official is None else [])
    assert "stock_201" in (out / "preflight_report.md").read_text(encoding="utf-8")
    assert "official_extracted_not_present" in (out / "GATE1_PROBE_REPORT.md").read_text(encoding="utf-8")


def test_claim_camera_interface_ignores_windows_not_implemented(monkeypatch):
    import usb_transport

    claimed = []

    class FakeUsbUtil:
        @staticmethod
        def claim_interface(dev, iface):
            claimed.append((dev, iface))

        @staticmethod
        def dispose_resources(dev):
            pass

    class FakeDev:
        def get_active_configuration(self):
            class _Iface:
                bInterfaceClass = 8
                bInterfaceSubClass = 6
                bInterfaceProtocol = 0x50
            return {(0, 0): _Iface()}

        def is_kernel_driver_active(self, _iface):
            raise NotImplementedError("Windows WinUSB does not support kernel driver detach")

    fake_usb = ModuleType("usb")
    fake_usb.util = FakeUsbUtil
    monkeypatch.setitem(sys.modules, "usb", fake_usb)
    monkeypatch.setitem(sys.modules, "usb.util", FakeUsbUtil)
    monkeypatch.setattr(usb_transport.sys, "platform", "win32")

    dev = FakeDev()
    usb_transport.claim_camera_interface(dev, interface_class=(8, 6, 0x50))
    assert claimed == [(dev, 0)]


def test_claim_camera_interface_windows_error_includes_zadig_hint(monkeypatch):
    import usb_transport

    disposed = []

    class FakeUsbUtil:
        @staticmethod
        def claim_interface(_dev, _iface):
            raise OSError("LIBUSB_ERROR_NOT_SUPPORTED")

        @staticmethod
        def dispose_resources(dev):
            disposed.append(dev)

    class FakeDev:
        def is_kernel_driver_active(self, _iface):
            raise NotImplementedError()

    fake_usb = ModuleType("usb")
    fake_usb.util = FakeUsbUtil
    monkeypatch.setitem(sys.modules, "usb", fake_usb)
    monkeypatch.setitem(sys.modules, "usb.util", FakeUsbUtil)
    monkeypatch.setattr(usb_transport.sys, "platform", "win32")

    dev = FakeDev()
    with pytest.raises(RuntimeError, match="054C:0336"):
        usb_transport.claim_camera_interface(dev)
    assert disposed == [dev]


def test_find_windows_msc_driver_opens_native_drive(monkeypatch):
    import usb_transport

    opened = []

    class FakeMscDriver:
        def __init__(self, path):
            opened.append(path)

    fake_pmca = ModuleType("pmca")
    fake_usb = ModuleType("pmca.usb")
    fake_drv = ModuleType("pmca.usb.driver")
    fake_win = ModuleType("pmca.usb.driver.windows")
    fake_msc = ModuleType("pmca.usb.driver.windows.msc")
    fake_msc.MscDriver = FakeMscDriver
    for name, mod in (
        ("pmca", fake_pmca),
        ("pmca.usb", fake_usb),
        ("pmca.usb.driver", fake_drv),
        ("pmca.usb.driver.windows", fake_win),
        ("pmca.usb.driver.windows.msc", fake_msc),
    ):
        monkeypatch.setitem(sys.modules, name, mod)

    monkeypatch.setattr(usb_transport.sys, "platform", "win32")
    monkeypatch.setattr(usb_transport, "_ensure_vendor_on_path", lambda: None)
    monkeypatch.setattr(
        usb_transport,
        "windows_camera_media",
        lambda: {"device_id": r"\\.\PHYSICALDRIVE2", "drive_letters": ["E:"]},
    )

    drv = usb_transport.find_windows_msc_driver()
    assert isinstance(drv, FakeMscDriver)
    assert opened == [r"\\.\E:"]


def test_wait_normal_return_handles_windows_sentinel_without_ctx(monkeypatch):
    import usb_transport

    disposed = []

    class FakeUsbCore:
        class USBError(Exception):
            pass

    class FakeUsbUtil:
        @staticmethod
        def dispose_resources(dev):
            disposed.append(dev)

    fake_usb = ModuleType("usb")
    fake_usb.core = FakeUsbCore
    fake_usb.util = FakeUsbUtil
    monkeypatch.setitem(sys.modules, "usb", fake_usb)
    monkeypatch.setitem(sys.modules, "usb.core", FakeUsbCore)
    monkeypatch.setitem(sys.modules, "usb.util", FakeUsbUtil)

    assert usb_transport.wait_normal_return(lambda: usb_transport._WINDOWS_MSC_PRESENT) is True
    assert disposed == []
