"""Only generated files are used. No camera, account or network is required."""

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import aspect6_backup as tool


class FileBackup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.top = Path(temp.name).resolve()
        self.src, self.a, self.b, self.out = [
            self.top / x for x in ("card", "hostA", "hostB", "out")
        ]
        for folder in (self.src, self.a, self.b, self.out):
            folder.mkdir()
        (self.src / "空目录").mkdir()
        (self.src / "DCIM").mkdir()
        (self.src / "DCIM" / "IMG.JPG").write_bytes(b"image" * 1024)
        (self.src / "settings.DAT").write_bytes(b"menu")
        (self.src / "空记录").touch()
        (self.src / ".hidden").write_bytes(b"record")

    def save(self):
        return tool.backup(self.src, self.a)[0]

    @staticmethod
    def snapshot(root):
        return {x.relative_to(root).as_posix(): x.read_bytes() if x.is_file() else None
                for x in root.rglob("*")}

    def test_round_trip_and_separate_repeated_runs(self):
        before = self.snapshot(self.src)
        first, second = tool.backup(self.src, self.a, self.b)
        self.assertEqual(first.fingerprint, second.fingerprint)
        self.assertEqual(first.count, 4)
        self.assertEqual(first.total, 5130)
        self.assertIn("同一卷", tool.volume_note(first.path, second.path))
        self.assertEqual(self.snapshot(first.path / "files"), before)
        for item in (first, second):
            self.assertEqual(tool.verify(item.path, first.fingerprint).count, 4)
            self.assertNotIn(str(self.top), (item.path / "manifest.json").read_text())
        for _ in range(2):
            result = tool.restore(second.path, self.out, first.fingerprint)
            self.assertEqual(self.snapshot(result.path / "files"), before)
        self.assertEqual(len(list(self.out.iterdir())), 2)
        self.assertEqual(before, self.snapshot(self.src))
        self.assertNotEqual(first.path, self.save().path)

    def test_wrong_external_receipt_refuses_restore_before_copy(self):
        first = self.save()
        for expected in ("0" * 64, "typo"):
            with self.assertRaises(tool.BackupError):
                tool.restore(first.path, self.out, expected)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_missing_extra_empty_and_changed_files(self):
        for action in ("remove", "add", "damage", "dir", "receipt", "manifest"):
            with self.subTest(action=action):
                folder = self.save().path
                data = folder / "files"
                if action == "remove":
                    (data / "空记录").unlink()
                if action == "add":
                    (data / "injected.txt").write_bytes(b"x")
                if action == "damage":
                    (data / "settings.DAT").write_bytes(b"edit")
                if action == "dir":
                    (data / "空目录").rmdir()
                if action == "receipt":
                    (folder / "VERIFIED.sha256").unlink()
                if action == "manifest":
                    forged = b'{"files":[{"path":"../../escape"}]}'
                    (folder / "manifest.json").write_bytes(forged)
                    (folder / "VERIFIED.sha256").write_bytes(sha256(forged).hexdigest().encode() + b"\n")
                with self.assertRaises(tool.BackupError):
                    tool.restore(folder, self.out)
                self.assertEqual(list(self.out.iterdir()), [])
                self.assertFalse((self.top / "escape").exists())

    def test_destination_separation(self):
        for dest, mirror in ((self.src, None), (self.src / "DCIM", None),
                             (self.top, None), (self.a, self.a), (self.a, self.top)):
            with self.assertRaises(tool.BackupError):
                tool.backup(self.src, dest, mirror)
        self.assertEqual(list(self.a.iterdir()), [])
        first = self.save()
        for dest in (first.path, first.path / "files", self.src):
            with self.assertRaises(tool.BackupError):
                tool.restore(first.path, dest)
        with self.assertRaises(tool.BackupError):
            tool.backup(first.path, self.out)

    def test_links_and_special_files_rejected(self):
        if os.name == "nt":
            self.skipTest("requires POSIX symlinks and FIFO")
        link = self.src / "link"
        for create in (lambda: link.symlink_to(self.b, target_is_directory=True),
                       lambda: link.hardlink_to(self.src / ".hidden"),
                       lambda: os.mkfifo(link)):
            create()
            with self.assertRaises(tool.BackupError):
                self.save()
            link.unlink()
        (self.top / "alias").symlink_to(self.a, target_is_directory=True)
        with self.assertRaises(tool.BackupError):
            tool.backup(self.src, self.top / "alias")
        self.assertFalse(list(self.a.iterdir()))

    def test_empty_oversize_and_low_space(self):
        with self.assertRaises(tool.BackupError):
            tool.backup(self.b, self.a)
        with patch.object(tool, "MAX_ENTRIES", 2), self.assertRaises(tool.BackupError):
            self.save()
        usage = shutil.disk_usage(self.top)._replace(free=1)
        with patch.object(tool.shutil, "disk_usage", return_value=usage):
            with self.assertRaises(tool.BackupError):
                self.save()
        self.assertFalse(list(self.a.iterdir()))

    def test_medium_changes_during_copy(self):
        def change(*_):
            (self.src / "new.jpg").write_bytes(b"changed")
        with self.assertRaises(tool.BackupError):
            tool.backup(self.src, self.a, progress=change)
        self.assertFalse(list(self.a.rglob("VERIFIED.sha256")))

    def test_failed_write_has_no_receipt(self):
        with patch.object(tool.os, "fsync", side_effect=OSError("simulated I/O")):
            with self.assertRaises((OSError, tool.BackupError)):
                self.save()
        self.assertFalse(list(self.a.rglob("VERIFIED.sha256")))
        for folder in self.a.iterdir():
            with self.assertRaises(tool.BackupError):
                tool.verify(folder)

    def test_stream_and_read_back(self):
        (self.src / "large.MP4").write_bytes(b"y" * (3 * 1024 * 1024 + 9))
        first = self.save()
        self.assertEqual(first.total, 5130 + 3 * 1024 * 1024 + 9)
        self.assertEqual(tool.verify(first.path).fingerprint, first.fingerprint)

    def test_preserve_names_and_normal_files(self):
        (self.src / "e\u0301.txt").write_text("accent", encoding="utf-8")
        (self.src / ".DS_Store").write_bytes(b"index")
        (self.src / ".Trashes").mkdir()
        expected = set(os.listdir(self.src)) - {".DS_Store", ".Trashes"}
        saved = self.save()
        self.assertEqual(saved.skipped, 2)
        recovered = tool.restore(saved.path, self.out, saved.fingerprint)
        self.assertEqual(set(os.listdir(recovered.path / "files")), expected)
        self.assertEqual(tool.verify(saved.path).count, 5)

    def test_rejected_ambiguous_names(self):
        for bad in ("CON", "LPT1.txt", "x:y", "x\\y", "x\n", "abc."):
            with self.assertRaises(tool.BackupError):
                tool.portable_name(bad)

    def test_partial_receipt_write_blocks_recovery(self):
        original = tool.sync

        def failing_sync(handle):
            original(handle)
            if any(self.a.rglob("VERIFIED.sha256")):
                raise OSError("last flush failed")

        with patch.object(tool, "sync", side_effect=failing_sync):
            with self.assertRaises((OSError, tool.BackupError)):
                self.save()
        with self.assertRaises(tool.BackupError):
            tool.restore(next(self.a.iterdir()), self.out)
        self.assertFalse(list(self.out.iterdir()))

    def test_backup_does_not_write_to_project_or_card(self):
        for marker in (".git", "DCIM"):
            (self.a / marker).mkdir()
            with self.assertRaises(tool.BackupError):
                self.save()
            self.assertEqual(list(self.a.iterdir()), [self.a / marker])
            (self.a / marker).rmdir()

    def test_mirror_failure_does_not_invalidate_finished_primary(self):
        def change(stage, index, total):
            if stage == "复制至 B" and index == 0:
                (self.src / "settings.DAT").write_bytes(b"altered")
        with self.assertRaises(tool.BackupError):
            tool.backup(self.src, self.a, self.b, change)
        self.assertEqual(tool.verify(next(self.a.iterdir())).count, 4)
        self.assertFalse(list(self.b.rglob("VERIFIED.sha256")))

    def test_readback_detects_changed_output(self):
        def change(stage, index, total):
            if stage == "逐项回读" and index == 0:
                folder = next(self.a.iterdir())
                (folder / "files" / "settings.DAT").write_bytes(b"junk")
        with self.assertRaises(tool.BackupError):
            tool.backup(self.src, self.a, progress=change)
        self.assertFalse(list(self.a.rglob("VERIFIED.sha256")))

    def test_new_backup_clears_previously_selected_copy(self):
        from unittest.mock import MagicMock
        ui = tool.Desktop.__new__(tool.Desktop)
        ui.root, ui.bar, ui.show = MagicMock(), MagicMock(), MagicMock()
        ui.busy, ui.buttons = False, []
        ui.inputs = {k: MagicMock() for k in
                     ("source", "primary", "mirror", "saved", "expected", "target")}
        ui.inputs["saved"].get.return_value = "yesterday"
        ui.inputs["expected"].get.return_value = "1" * 64
        with patch("threading.Thread"):
            ui.start("backup")
        for key in ("saved", "expected"):
            ui.inputs[key].set.assert_called_with("")

    def test_cli_empty_flags_must_not_reduce_checks(self):
        saved = self.save()
        exe = [sys.executable, "-IB", str(Path(tool.__file__).resolve())]
        for params in (["backup", self.src, self.b, "--mirror", ""],
                       ["verify", saved.path, "--expected", ""],
                       ["restore", saved.path, self.out, "--expected", ""]):
            with self.subTest(operation=params[0]):
                r = subprocess.run([*exe, *params], capture_output=True)
                self.assertNotEqual(r.returncode, 0)
        self.assertFalse(list(self.b.iterdir()))
        self.assertFalse(list(self.out.iterdir()))

    def test_no_file_names_or_payloads_in_cli_messages(self):
        secret = "mock-private-name"
        (self.src / secret).write_bytes(b"private-payload")
        exe = [sys.executable, "-IB", str(Path(tool.__file__).resolve())]
        result = subprocess.run([*exe, "backup", str(self.src), str(self.a)],
                                capture_output=True, check=True)
        folder = next(self.a.iterdir())
        (folder / "files" / secret).write_bytes(b"corrupt")
        fail = subprocess.run([*exe, "verify", str(folder)], capture_output=True)
        self.assertNotEqual(fail.returncode, 0)
        for output in (fail.stderr, fail.stdout, result.stdout, result.stderr):
            self.assertNotIn(secret.encode(), output)
            self.assertNotIn(str(self.top).encode(), output)
            self.assertNotIn(b"private-payload", output)


if __name__ == "__main__":
    unittest.main()
