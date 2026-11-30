import os
from pathlib import Path
import stat
import tempfile
import unittest

from private_file import write_private_new


class PrivateFileTests(unittest.TestCase):
    def test_existing_file_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report"
            path.write_text("old", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                write_private_new(path, "new")
            self.assertEqual(path.read_text(encoding="utf-8"), "old")

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_new_file_is_private_even_with_permissive_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report"
            previous = os.umask(0)
            try:
                write_private_new(path, "private")
            finally:
                os.umask(previous)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
