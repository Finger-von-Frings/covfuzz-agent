"""All writes in these tests are to disposable fixtures."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from covfuzz_agent import file_safety as guard


class FileSafetyTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "notes"
        self.original = b"unedited\r\nwith non-text bytes\x00\xff"
        self.file.write_bytes(self.original)

    def test_restore_bytes_and_permissions(self):
        mode = self.file.stat().st_mode
        with guard.preserve_file(self.file):
            self.file.write_text("changed")
            self.file.chmod(0o400)
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertEqual(self.file.stat().st_mode, mode)

    def test_error_restores_actual_driver(self):
        driver = self.root / "fuzz" / "driver.c"
        driver.parent.mkdir()
        driver.write_bytes(self.original)

        @guard.preserve_workspace_driver
        def dummy(spec_path, workspace_dir):
            driver.write_bytes(b"temporary")
            raise RuntimeError("interrupted")

        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            dummy(workspace_dir=self.root, spec_path=None)
        self.assertEqual(driver.read_bytes(), self.original)

    def test_restore_missing_file(self):
        with guard.preserve_file(self.file):
            self.file.unlink()
        self.assertEqual(self.file.read_bytes(), self.original)

    def test_refuse_linked_file(self):
        link = self.root / "linked"
        link.symlink_to(self.file)
        with self.assertRaises(ValueError), guard.preserve_file(link):
            self.fail("followed a symlink")

    def test_existing_directory_untouched(self):
        with self.assertRaises(FileExistsError):
            guard.new_output(self.root)
        self.assertEqual(self.file.read_bytes(), self.original)

    def test_no_archive_writes_even_via_alias(self):
        archive = self.root / "archive"
        archive.mkdir()
        (self.root / "alias").symlink_to(archive)
        with patch.object(guard, "ARCHIVE", archive):
            for p in (archive, archive / "new", self.root / "alias" / "new"):
                with self.assertRaises(ValueError):
                    guard.new_output(p)
        self.assertEqual(list(archive.iterdir()), [])

    def test_reserve_once(self):
        folder = self.root / "runs" / "new"
        self.assertTrue(guard.new_output(folder).is_dir())
        with self.assertRaises(FileExistsError):
            guard.new_output(folder)
