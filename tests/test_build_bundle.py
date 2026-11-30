import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_bundle


class BuildBundleTests(unittest.TestCase):
    def test_allowlist_excludes_private_files_and_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "module.py").write_text("print('ok')\n", encoding="utf-8")
            (source / "private.log").write_text("sensitive", encoding="utf-8")
            first, second = root / "a.zip", root / "b.zip"
            with patch.object(build_bundle, "BUNDLE_FILES", ("module.py",)):
                self.assertEqual(build_bundle.build(source, first), 1)
                build_bundle.build(source, second)
                with self.assertRaises(FileExistsError):
                    build_bundle.build(source, first)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with zipfile.ZipFile(first) as bundle:
                self.assertEqual(bundle.namelist(), ["module.py"])
                self.assertNotIn(b"sensitive", bundle.read("module.py"))

    def test_missing_or_large_input_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            output = root / "out.zip"
            with patch.object(build_bundle, "BUNDLE_FILES", ("missing.py",)):
                with self.assertRaises((OSError, ValueError)):
                    build_bundle.build(source, output)
            self.assertFalse(output.exists())
            (source / "large.py").write_bytes(b"1234")
            with patch.object(build_bundle, "BUNDLE_FILES", ("large.py",)), patch.object(build_bundle, "MAX_TOTAL_BYTES", 3):
                with self.assertRaises(ValueError):
                    build_bundle.build(source, output)
            self.assertFalse(output.exists())

    @unittest.skipUnless(os.name == "posix", "symlink creation may require elevated privileges on Windows")
    def test_symlink_source_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            secret = root / "secret"
            secret.write_text("secret", encoding="utf-8")
            (source / "module.py").symlink_to(secret)
            with patch.object(build_bundle, "BUNDLE_FILES", ("module.py",)):
                with self.assertRaises(ValueError):
                    build_bundle.build(source, root / "out.zip")


if __name__ == "__main__":
    unittest.main()
