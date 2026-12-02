import tempfile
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


if __name__ == '__main__':
    unittest.main()
