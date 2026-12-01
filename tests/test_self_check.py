import unittest
from unittest.mock import patch

from self_check import inspect


class SelfCheckTests(unittest.TestCase):
    def test_self_check_does_not_assert_installation_or_route_safety(self):
        result = inspect()
        self.assertIs(result['route_and_dns_changes'], False)
        self.assertIs(result['ready_to_install'], False)
        self.assertEqual(result['capture_test'], 'not attempted')
        self.assertIsInstance(result['python_supported'], bool)
        self.assertIsInstance(result['test_runner_available'], bool)

    def test_self_check_opens_no_sockets_or_child_processes(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network')), \
             patch('subprocess.Popen', side_effect=AssertionError('unexpected process')):
            self.assertFalse(inspect()['route_and_dns_changes'])

    def test_missing_tls_module_is_reported(self):
        with patch('self_check.ssl', None):
            self.assertFalse(inspect()['tls_support'])
