import unittest

from fqdn_runtime import find_address


class RuntimeFqdnTests(unittest.TestCase):
    def test_exact_address_reports_parent_and_policy(self):
        data = '''policy-name: default
group-name: vpn-list
entry:
fqdn: cdn.game.example.
parent: game.example.
ipv4:
address: 8.8.8.8
ttl: 100
entry:
fqdn: other.example.
ipv4:
address: 8.8.4.4
'''
        result = find_address(data, '8.8.8.8')
        self.assertEqual(result['matches'], [{'policy': 'default', 'group': 'vpn-list',
                                              'domain': 'cdn.game.example', 'parent': 'game.example'}])
        self.assertFalse(result['network_changes'])
        self.assertEqual(result['target_address'], '8.8.8.8')

    def test_bad_or_contextless_address_is_not_claimed(self):
        result = find_address('group-name: vpn\naddress: 8.8.8.8\naddress: not-an-ip\n', '8.8.8.8')
        self.assertEqual(result['matches'], [])
        self.assertEqual(result['malformed_matching_or_address_lines'], 2)
        with self.assertRaises(ValueError):
            find_address('Command error', '8.8.8.8')


if __name__ == '__main__':
    unittest.main()
