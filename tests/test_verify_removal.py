import copy
import unittest
from unittest.mock import patch

from verify_removal import verify, detect_one


def snapshot(when):
    return {'created_at': when, 'network_changes': False,
            'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
            'groups': [{'name': 'vpn', 'entries': ['service.ru', 'example.com'], 'excluded_entries': [],
                        'routes': [{'interface': 'Wireguard0'}]},
                       {'name': 'other', 'entries': ['other.com'], 'excluded_entries': [], 'routes': []}]}


class VerifyRemovalTests(unittest.TestCase):
    def setUp(self):
        self.before = snapshot('2026-12-04T10:00:00+00:00')
        self.after = copy.deepcopy(self.before)
        self.after['created_at'] = '2026-12-04T10:01:00+00:00'
        self.after['groups'][0]['entries'].remove('service.ru')

    def test_exact_ru_removal_is_only_historical_evidence(self):
        original = copy.deepcopy(self.before), copy.deepcopy(self.after)
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = verify(self.before, self.after, 'vpn', 'service.ru')
        self.assertTrue(result['historical_match_for_manual_review'])
        self.assertFalse(result['automatic_rollback_allowed'])
        self.assertFalse(result['live_state_verified'])
        self.assertFalse(result['actual_route_verified'])
        self.assertEqual((self.before, self.after), original)

    def test_other_group_change_or_extra_removal_is_not_exact(self):
        for change in ('other_group', 'extra_entry', 'route'):
            later = copy.deepcopy(self.after)
            if change == 'other_group':
                later['groups'][1]['entries'].clear()
            elif change == 'extra_entry':
                later['groups'][0]['entries'].remove('example.com')
            else:
                later['groups'][0]['routes'].clear()
            with self.subTest(change=change):
                result = verify(self.before, later, 'vpn', 'service.ru')
                self.assertFalse(result['historical_match_for_manual_review'])

    def test_unknown_source_or_reversed_time_are_not_comparable(self):
        for change in ('source', 'time'):
            later = copy.deepcopy(self.after)
            if change == 'source':
                later.pop('source_commands')
            else:
                later['created_at'] = '2026-12-04T09:00:00+00:00'
            with self.subTest(change=change):
                result = verify(self.before, later, 'vpn', 'service.ru')
                self.assertTrue(result['expected_single_removal_in_saved_text'])
                self.assertFalse(result['historical_match_for_manual_review'])

    def test_missing_entry_and_noncanonical_names_rejected(self):
        for name in ('missing.com', 'SERVICE.RU', 'service.ru.', 'a.ru\nno object-group fqdn vpn'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify(self.before, self.after, 'vpn', name)

    def test_unchanged_snapshot_is_not_a_removal(self):
        result = verify(self.before, self.before, 'vpn', 'service.ru')
        self.assertTrue(result['no_text_change_observed'])
        self.assertFalse(result['historical_match_for_manual_review'])

    def test_detect_one_never_guesses_when_other_data_changed(self):
        single = detect_one(self.before, self.after)
        self.assertEqual(single['state'], 'single_removal_in_saved_text')
        self.assertEqual(single['domain'], 'service.ru')
        changed = copy.deepcopy(self.after)
        changed['groups'][1]['entries'].clear()
        self.assertEqual(detect_one(self.before, changed)['state'], 'not_one_removal')
        self.assertEqual(detect_one(self.before, self.before)['state'], 'not_one_removal')
