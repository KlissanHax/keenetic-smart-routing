import unittest

from self_check import inspect


class SelfCheckTests(unittest.TestCase):
    def test_self_check_does_not_assert_installation_or_route_safety(self):
        result = inspect()
        self.assertIs(result['route_and_dns_changes'], False)
        self.assertIs(result['ready_to_install'], False)
        self.assertEqual(result['capture_test'], 'not attempted')
        self.assertIsInstance(result['python_supported'], bool)
