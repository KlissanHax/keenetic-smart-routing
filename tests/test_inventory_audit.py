import unittest
from unittest.mock import patch

from inventory_audit import audit


class InventoryAuditTests(unittest.TestCase):
    def test_findings_are_textual_private_and_read_only(self):
        snapshot = {'network_changes': False, 'groups': [
            {'name': 'vpn', 'entries': ['example.ru', 'example.com', 'cloudfront.net'],
             'excluded_entries': [], 'routes': [{'interface': 'Wireguard0'}]},
            {'name': 'other', 'entries': ['example.com', 'child.example.com', 'notexample.com'],
             'excluded_entries': [], 'routes': []}]}
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = audit(snapshot)
        self.assertFalse(result['network_changes'])
        findings = result['findings']
        self.assertEqual(findings['ru_entries'][0]['entry'], 'example.ru')
        self.assertEqual(findings['duplicates'][0]['groups'], ['other', 'vpn'])
        self.assertEqual(findings['shared_platform_entries'][0]['scope'], 'whole_platform')
        self.assertEqual(findings['parent_child'][0]['child'], 'child.example.com')
        self.assertEqual(len(findings['parent_child']), 1)

    def test_incomplete_snapshots_fail_closed(self):
        with self.assertRaises(ValueError):
            audit({'network_changes': False, 'groups': [{'name': 'g'}]})

    def test_findings_are_bounded_and_truncation_is_explicit(self):
        entries = ['host%d.ru' % i for i in range(1100)]
        snapshot = {'network_changes': False, 'groups': [
            {'name': 'vpn', 'entries': entries, 'excluded_entries': [], 'routes': []}]}
        result = audit(snapshot)
        self.assertTrue(result['truncated'])
        self.assertEqual(len(result['findings']['ru_entries']), 1000)

    def test_related_exclusions_are_not_declared_conflicts(self):
        snapshot = {'network_changes': False, 'groups': [
            {'name': 'g', 'entries': ['example.com', 'child.test.com'],
             'excluded_entries': ['safe.example.com', 'test.com'], 'routes': []}]}
        findings = audit(snapshot)['findings']['exclusion_interactions']
        self.assertEqual(len(findings), 2)
        self.assertEqual({(item['include'], item['exclude']) for item in findings},
                         {('example.com', 'safe.example.com'), ('child.test.com', 'test.com')})
