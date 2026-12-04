import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from backup_evidence import compare_files


class BackupEvidenceTests(unittest.TestCase):
    def test_equal_or_different_files_do_not_prove_backup_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = root / 'one', root / 'two'
            first.write_bytes(b'private-example')
            second.write_bytes(b'private-example')
            with patch('socket.socket', side_effect=AssertionError('unexpected network')):
                result = compare_files(first, second)
            self.assertTrue(result['same_bytes'])
            self.assertFalse(result['backup_origin_verified'])
            self.assertFalse(result['backup_complete_verified'])
            self.assertFalse(result['restore_tested'])
            self.assertFalse(result['ready_to_apply'])
            self.assertNotIn('private-example', str(result))
            self.assertNotIn(str(root), str(result))
            second.write_bytes(b'different')
            self.assertFalse(compare_files(first, second)['same_bytes'])

    def test_empty_oversized_and_symlink_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = root / 'one', root / 'two'
            first.write_bytes(b'x')
            second.write_bytes(b'')
            with self.assertRaises(ValueError):
                compare_files(first, second)
            second.write_bytes(b'xy')
            with patch('backup_evidence.MAX_BACKUP_BYTES', 1), self.assertRaises(ValueError):
                compare_files(first, second)
            if hasattr(second, 'symlink_to'):
                try:
                    link = root / 'link'
                    link.symlink_to(first)
                except OSError:
                    return
                with self.assertRaises((ValueError, OSError)):
                    compare_files(first, link)

    def test_cli_prints_only_summary_and_does_not_create_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = root / 'one', root / 'two'
            first.write_bytes(b'private-example')
            second.write_bytes(b'private-example')
            result = subprocess.run([sys.executable, 'backup_evidence.py', str(first), str(second)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue(json.loads(result.stdout)['same_bytes'])
            self.assertNotIn(b'private-example', result.stdout)
            self.assertEqual(sorted(path.name for path in root.iterdir()), ['one', 'two'])
