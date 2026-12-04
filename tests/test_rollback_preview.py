import copy
import unittest

from rollback_preview import preview


def snapshot():
    return {'created_at': '2026-01-01T10:00:00+00:00', 'network_changes': False,
            'source_commands': ['show sc object-group fqdn', 'show sc dns-proxy route'], 'groups': [
        {'name': 'vpn', 'entries': ['existing.example'], 'excluded_entries': [],
         'routes': [{'interface': 'Wireguard0'}]},
        {'name': 'other', 'entries': [], 'excluded_entries': [], 'routes': []}]}


class RollbackPreviewTests(unittest.TestCase):
    def test_differing_sources_withhold_rollback_suggestion(self):
        before = snapshot()
        current = copy.deepcopy(before)
        current['created_at'] = '2026-01-01T10:01:00+00:00'
        current['groups'][0]['entries'].append('new.example')
        current['source_commands'] = ['show rc object-group fqdn', 'show rc dns-proxy route']
        result = preview(before, current, 'vpn', ['new.example'])
        self.assertFalse(result['snapshot_sources_match'])
        self.assertFalse(result['snapshot_matches_expected'])
        self.assertEqual(result['entries_that_would_be_removed'], [])

    def test_only_new_entries_are_candidates_for_removal(self):
        before = snapshot()
        current = copy.deepcopy(before)
        current['created_at'] = '2026-01-01T10:01:00+00:00'
        current['groups'][0]['entries'].append('new.example')
        original = copy.deepcopy(current)
        result = preview(before, current, 'vpn', ['existing.example', 'new.example'])
        self.assertEqual(result['entries_that_would_be_removed'], ['new.example'])
        self.assertEqual(result['already_present_before'], ['existing.example'])
        self.assertTrue(result['snapshot_matches_expected'])
        self.assertFalse(result['network_changes'])
        self.assertEqual(current, original)

    def test_concurrent_change_withholds_rollback_suggestion(self):
        before = snapshot()
        current = copy.deepcopy(before)
        current['created_at'] = '2026-01-01T10:01:00+00:00'
        current['groups'][0]['entries'].extend(['new.example', 'other.example'])
        result = preview(before, current, 'vpn', ['new.example'])
        self.assertFalse(result['snapshot_matches_expected'])
        self.assertEqual(result['entries_that_would_be_removed'], [])
        self.assertTrue(result['observed_changes_for_review'])

    def test_change_in_another_group_also_withholds_suggestion(self):
        before = snapshot()
        current = copy.deepcopy(before)
        current['created_at'] = '2026-01-01T10:01:00+00:00'
        current['groups'][0]['entries'].append('new.example')
        current['groups'][1]['routes'].append({'interface': 'eth3'})
        result = preview(before, current, 'vpn', ['new.example'])
        self.assertFalse(result['snapshot_matches_expected'])
        self.assertEqual(result['entries_that_would_be_removed'], [])

    def test_existing_entry_is_never_suggested_for_removal(self):
        before, current = snapshot(), snapshot()
        current['created_at'] = '2026-01-01T10:01:00+00:00'
        result = preview(before, current, 'vpn', ['existing.example'])
        self.assertTrue(result['snapshot_matches_expected'])
        self.assertEqual(result['entries_that_would_be_removed'], [])

    def test_ru_selection_is_rejected(self):
        with self.assertRaises(ValueError):
            preview(snapshot(), snapshot(), 'vpn', ['example.ru'])

    def test_missing_equal_or_reversed_timestamps_withhold_suggestion(self):
        before = snapshot()
        for value in (None, '2026-01-01T10:00:00+00:00', '2026-01-01T09:59:00+00:00', '2026-01-01T10:01:00'):
            current = copy.deepcopy(before)
            current['created_at'] = value
            current['groups'][0]['entries'].append('new.example')
            with self.subTest(value=value):
                result = preview(before, current, 'vpn', ['new.example'])
                self.assertFalse(result['snapshot_timestamps_ordered'])
                self.assertEqual(result['entries_that_would_be_removed'], [])
