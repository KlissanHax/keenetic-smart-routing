from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from trial_preflight import id_conflicts


class TrialPreflightTests(unittest.TestCase):
    def test_existing_process_and_account_are_reported_without_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = root / 'proc'
            process = proc / '123'
            process.mkdir(parents=True)
            (process / 'status').write_text('Uid:\t19001\t19001\t19001\t19001\nGid:\t19002\t19002\t19002\t19002\nGroups:\t19003\n', encoding='ascii')
            passwd = root / 'passwd'
            passwd.write_text('user:x:19001:19002::/home/user:/bin/sh\n', encoding='utf-8')
            group = root / 'group'
            group.write_text('test:x:19002:\n', encoding='utf-8')
            with patch('socket.socket', side_effect=AssertionError('unexpected network')):
                result = id_conflicts(19001, 19002, proc, (passwd,), (group,))
            self.assertTrue(result['uid_active'])
            self.assertTrue(result['gid_active'])
            self.assertTrue(result['uid_in_account_files'])
            self.assertTrue(result['gid_in_group_files'])
            self.assertTrue(result['gid_in_passwd_primary'])
            self.assertTrue(result['process_check_complete'])
            self.assertTrue(result['account_check_complete'])

    def test_primary_gid_and_malformed_account_records_are_not_overlooked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = root / 'proc'
            proc.mkdir()
            passwd = root / 'passwd'
            passwd.write_text('user:x:10000:19002::/home/user:/bin/sh\ninvalid-record\n', encoding='utf-8')
            group = root / 'group'
            group.write_text('other:x:30000:\n', encoding='utf-8')
            result = id_conflicts(19001, 19002, proc, (passwd,), (group,))
            self.assertTrue(result['gid_in_passwd_primary'])
            self.assertFalse(result['gid_in_group_files'])
            self.assertFalse(result['account_check_complete'])

    def test_malformed_group_records_are_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = root / 'proc'
            proc.mkdir()
            passwd = root / 'passwd'
            passwd.write_text('user:x:10000:10000::/home/user:/bin/sh\n', encoding='utf-8')
            group = root / 'group'
            group.write_text('broken:x:not-a-gid:\n', encoding='utf-8')
            self.assertFalse(id_conflicts(19001, 19002, proc, (passwd,), (group,))['account_check_complete'])

    def test_oversized_account_files_are_not_silently_truncated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = root / 'proc'
            proc.mkdir()
            passwd = root / 'passwd'
            passwd.write_text('user:x:10000:10000::/home/user:/bin/sh\n', encoding='utf-8')
            group = root / 'group'
            group.write_text('other:x:30000:\n', encoding='utf-8')
            with patch('trial_preflight.MAX_ACCOUNT_CHARS', 10):
                result = id_conflicts(19001, 19002, proc, (passwd,), (group,))
            self.assertFalse(result['account_check_complete'])

    def test_missing_data_is_not_claimed_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = id_conflicts(19001, 19002, root / 'missing', (root / 'none',), (root / 'none',))
            self.assertFalse(result['process_check_complete'])
            self.assertFalse(result['account_check_complete'])

    def test_root_and_shared_nobody_are_rejected(self):
        for uid, gid in ((0, 100), (100, 0), (65534, 100), (100, 65534)):
            with self.subTest(uid=uid, gid=gid), self.assertRaises(ValueError):
                id_conflicts(uid, gid)
