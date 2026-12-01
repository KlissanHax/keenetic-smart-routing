import copy
import unittest

from inventory_diff import compare


def sample():
    return {'network_changes': False, 'groups': [{'name': 'g1', 'entries': ['example.com', 'site.ru'],
            'excluded_entries': [], 'routes': [{'interface': 'Wireguard0', 'auto': 'yes'}]}]}


class InventoryDiffTests(unittest.TestCase):
    def test_domain_and_route_changes(self):
        before = sample()
        after = copy.deepcopy(before)
        after['groups'][0]['entries'] = ['example.com', 'new.example']
        after['groups'][0]['routes'][0]['auto'] = 'no'
        result = compare(before, after)
        self.assertFalse(result['network_changes'])
        change = result['changes'][0]
        self.assertEqual(change['entries_added'], ['new.example'])
        self.assertEqual(change['entries_removed'], ['site.ru'])
        self.assertEqual(change['routes_added'], [{'auto': 'no', 'interface': 'Wireguard0'}])
        self.assertEqual(change['routes_removed'], [{'auto': 'yes', 'interface': 'Wireguard0'}])

    def test_unchanged_and_empty_group_addition(self):
        self.assertEqual(compare(sample(), sample())['changes'], [])
        after = sample()
        after['groups'].append({'name': 'empty', 'entries': [], 'excluded_entries': [], 'routes': []})
        self.assertTrue(compare(sample(), after)['changes'][0]['group_added'])

    def test_summary_or_invalid_snapshots_fail_closed(self):
        bad = sample()
        del bad['groups'][0]['entries']
        with self.assertRaises(ValueError):
            compare(sample(), bad)
        bad = sample()
        bad['groups'][0]['entries'].append('example.com')
        with self.assertRaises(ValueError):
            compare(sample(), bad)
        bad = sample()
        bad['groups'][0]['routes'][0]['unknown'] = 'x'
        with self.assertRaises(ValueError):
            compare(sample(), bad)
