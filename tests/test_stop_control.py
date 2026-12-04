import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from stop_control import open_control_dir, request_stop, consume_stop, eligible_instance, instance_ended


class StopConfirmationSafetyTests(unittest.TestCase):
    def test_missing_proc_file_requires_a_separate_absence_check(self):
        identity = {'boot_id': 'a' * 32, 'start_ticks': 42}
        with patch.object(Path, 'is_dir', return_value=True), patch.object(Path, 'open', side_effect=FileNotFoundError):
            for error, expected in ((None, None), (PermissionError(), None), (ProcessLookupError(), True)):
                with self.subTest(error=error), patch('stop_control.os.kill', side_effect=error, create=True) as probe:
                    self.assertIs(instance_ended(123, identity), expected)
                    probe.assert_called_once_with(123, 0)
            with patch('stop_control.os.kill', create=True) as probe:
                self.assertIsNone(instance_ended(123, identity, Path('/synthetic-proc')))
                probe.assert_not_called()


@unittest.skipUnless(os.name == 'posix', 'secure POSIX control directory required')
class StopControlTests(unittest.TestCase):
    def test_request_targets_only_matching_random_instance(self):
        with tempfile.TemporaryDirectory() as directory:
            fd = open_control_dir(directory)
            try:
                token, other = 'a' * 32, 'b' * 32
                request_stop(fd, token)
                self.assertFalse(consume_stop(fd, other))
                self.assertTrue(consume_stop(fd, token))
                self.assertFalse(consume_stop(fd, token))
                with self.assertRaises(ValueError):
                    request_stop(fd, '../other')
            finally:
                os.close(fd)

    def test_shared_directory_and_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shared = root / 'shared'
            shared.mkdir(mode=0o755)
            shared.chmod(0o755)
            with self.assertRaises(ValueError):
                open_control_dir(shared)
            link = root / 'link'
            link.symlink_to(shared, target_is_directory=True)
            with self.assertRaises((ValueError, OSError)):
                open_control_dir(link)

    def test_invalid_or_symlink_marker_never_stops(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            token = 'c' * 32
            (root / ('stop-' + token)).symlink_to(root / 'other')
            fd = open_control_dir(root)
            try:
                with self.assertRaises((ValueError, OSError)):
                    consume_stop(fd, token)
            finally:
                os.close(fd)

    def test_process_identity_owner_and_command_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process = root / '123'
            process.mkdir()
            (process / 'cmdline').write_bytes(b'python3\0/opt/scanner/observer.py\0')
            (process / 'status').write_text('Uid:\t1001\t1001\t1001\t1001\n')
            identity = {'boot_id': 'a' * 32, 'start_ticks': 42}
            event = {'stage': 'heartbeat', 'pid': 123, 'identity': identity, 'control_token': 'a' * 32}
            with patch('stop_control.os.geteuid', return_value=1001), patch('stop_control.read_identity', return_value=identity):
                self.assertTrue(eligible_instance(event, root))
                (process / 'cmdline').write_bytes(b'python3\0other.py\0')
                self.assertFalse(eligible_instance(event, root))
                event['stage'] = 'stopped'
                self.assertFalse(eligible_instance(event, root))

    def test_exit_confirmation_requires_proc_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process = root / '123'
            process.mkdir()
            (process / 'stat').write_bytes(b'123 (python) S 1 2 3')
            identity = {'boot_id': 'a' * 32, 'start_ticks': 42}
            with patch('stop_control.read_identity', return_value=identity):
                self.assertFalse(instance_ended(123, identity, root))
            (process / 'stat').write_bytes(b'123 (python) Z 1 2 3')
            self.assertTrue(instance_ended(123, identity, root))
            self.assertIsNone(instance_ended(123, identity, root / 'missing'))
            self.assertIsNone(instance_ended('../123', identity, root))
            self.assertIsNone(instance_ended(123, {'boot_id': 'a' * 32, 'start_ticks': True}, root))
