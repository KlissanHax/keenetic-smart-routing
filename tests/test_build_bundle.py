import os
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_bundle


class BuildBundleTests(unittest.TestCase):
    def test_real_bundle_contains_working_offline_smoke_dependencies(self):
        source = Path(build_bundle.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'source.zip'
            extracted = root / 'extracted'
            extracted.mkdir()
            build_bundle.build(source, archive)
            with zipfile.ZipFile(archive) as bundle:
                bundle.extractall(extracted)  # Only the builder's fixed local allowlist.
            process = subprocess.run([sys.executable, '-B', str(extracted / 'offline_smoke.py')],
                                     capture_output=True, text=True, timeout=15, cwd=extracted)
            self.assertEqual(process.returncode, 0, process.stderr)
            data = json.loads(process.stdout)
            self.assertTrue(data['ok'])
            self.assertFalse(data['network_changes'])
            demo = subprocess.run([sys.executable, '-B', 'demo_dashboard.py', '--check'], cwd=extracted,
                                  capture_output=True, timeout=15, check=True)
            self.assertIn(b'No server started', demo.stdout)
            example = [sys.executable, '-B', 'demo_cases.py', '--out', 'examples.html']
            subprocess.run(example, cwd=extracted, capture_output=True, timeout=15, check=True)
            page = (extracted / 'examples.html').read_text(encoding='utf-8')
            self.assertEqual(page, (extracted / 'START-HERE.html').read_text(encoding='utf-8'))
            self.assertEqual(page.count('<summary>'), 14)
            for label in ('Оставить в VPN', 'Проверить позже', 'Проверить вручную', 'Как вернуть домен'):
                self.assertIn(label, page)
            self.assertNotIn('/maintenance', page)
            self.assertEqual(page.count('<table>'), 7)
            self.assertIn('один внешний IP', page)
            self.assertIn('id="dns"', page)
            self.assertIn('NXDOMAIN', page)
            self.assertIn('Прошло больше десяти минут', page)
            self.assertIn("default-src 'none'", page)
            for value in ('<script', 'http://', 'https://', '<form', '8.8.8.8', '1.1.1.1'):
                self.assertNotIn(value, page)
            self.assertNotEqual(subprocess.run(example, cwd=extracted, capture_output=True, timeout=15).returncode, 0)
            self.assertTrue((extracted / 'Start-Demo.cmd').is_file())
            self.assertFalse(any(extracted.rglob('*.log')))
            self.assertFalse(any(extracted.rglob('*.pyc')))

    def test_demo_session_is_preview_only(self):
        from datetime import datetime, timezone
        from demo_dashboard import check_session, demo_files
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inventory, _ = demo_files(root, datetime.now(timezone.utc))
            with patch('socket.socket', side_effect=AssertionError), patch('subprocess.Popen', side_effect=AssertionError), \
                    patch('threading.Thread.start', side_effect=AssertionError):
                self.assertTrue(check_session(inventory, root))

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

    def test_unstable_source_aborts_before_creating_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'module.py').write_text('pass\n', encoding='utf-8')
            output = root / 'source.zip'
            with patch.object(build_bundle, 'BUNDLE_FILES', ('module.py',)), \
                 patch('build_bundle.read_bounded_file', side_effect=ValueError('input changed')) as read:
                with self.assertRaises(ValueError):
                    build_bundle.build(root, output)
            self.assertTrue(read.call_args.kwargs['require_stable'])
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
