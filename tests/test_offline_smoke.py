import unittest
from unittest.mock import patch

from offline_smoke import run


class OfflineSmokeTests(unittest.TestCase):
    def test_synthetic_checks_never_open_sockets_or_processes(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network')), \
             patch('subprocess.Popen', side_effect=AssertionError('unexpected process')):
            result = run()
        self.assertTrue(result)
        self.assertTrue(result['serial_pause_resume'])
        self.assertTrue(result['shared_exit_stops_batch'])
        self.assertTrue(all(result.values()))
