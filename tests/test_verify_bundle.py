import tempfile
import stat
import warnings
from pathlib import Path
import unittest
import zipfile

import build_bundle
import verify_bundle


class VerifyBundleTests(unittest.TestCase):
    def test_created_bundle_matches_without_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bundle.zip'
            build_bundle.build(Path.cwd(), path)
            result = verify_bundle.verify(path, Path.cwd())
            self.assertTrue(result['matches_local_sources'])
            self.assertEqual(result['file_count'], len(build_bundle.BUNDLE_FILES))
            self.assertEqual([item.name for item in Path(tmp).iterdir()], ['bundle.zip'])

    def test_extra_or_duplicate_files_are_rejected(self):
        for name in ('unexpected.txt', 'README.md'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'bundle.zip'
                build_bundle.build(Path.cwd(), path)
                with warnings.catch_warnings(), zipfile.ZipFile(path, 'a') as bundle:
                    warnings.simplefilter('ignore', UserWarning)
                    bundle.writestr(name, 'no')
                with self.assertRaises(ValueError):
                    verify_bundle.verify(path, Path.cwd())

    def test_changed_file_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bundle.zip'
            with zipfile.ZipFile(path, 'w') as bundle:
                for name, content in build_bundle.read_sources(Path.cwd()):
                    bundle.writestr(name, b'changed' if name == 'README.md' else content)
            result = verify_bundle.verify(path, Path.cwd())
            self.assertFalse(result['matches_local_sources'])
            self.assertEqual(result['different_files'], ['README.md'])

    def test_symlink_entry_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bundle.zip'
            with zipfile.ZipFile(path, 'w') as bundle:
                for name, content in build_bundle.read_sources(Path.cwd()):
                    info = zipfile.ZipInfo(name)
                    if name == 'README.md':
                        info.create_system = 3
                        info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    bundle.writestr(info, content)
            with self.assertRaises(ValueError):
                verify_bundle.verify(path, Path.cwd())


if __name__ == '__main__':
    unittest.main()
