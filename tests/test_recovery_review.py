import copy
import unittest
from unittest.mock import patch

from recovery_review import assess


def sample(minute, first=200, second=200):
    return {'domain': 'example.com', 'started_at': f'2026-12-04T10:{minute:02}:00+00:00',
            'target_address': '8.8.8.8', 'automatic_route_change': False, 'egress_distinct': True,
            'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': first}]},
                             {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': second}]}]}


def series(items):
    return {'network_changes': False, 'automatically_approved': False, 'error_type': None,
            'review': {'network_changes': False, 'automatically_approved': False, 'blocking_confirmed': False},
            'comparisons': items, 'context_label': 'home'}


class RecoveryReviewTests(unittest.TestCase):
    def test_spaced_responses_are_only_a_manual_review_hint(self):
        data = series([sample(0), sample(5), sample(10)])
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = assess(data, '2026-12-04T10:11:00+00:00')
        self.assertEqual(result['state'], 'repeated_root_responses_review_manually')
        self.assertFalse(result['automatic_removal_allowed'])
        self.assertFalse(result['actual_route_verified'])
        self.assertFalse(result['service_content_verified'])
        self.assertTrue(result['series_reviewable'])

    def test_consistent_denial_is_reviewable_but_not_recovery(self):
        data = series([sample(0, first=403), sample(5, first=403), sample(10, first=403)])
        result = assess(data, '2026-12-04T10:11:00+00:00')
        self.assertEqual(result['state'], 'repeated_difference_review_manually')
        self.assertTrue(result['series_reviewable'])
        self.assertFalse(result['automatic_removal_allowed'])

    def test_one_success_or_short_spacing_is_not_sufficient(self):
        for records in ([sample(0)], [sample(0), sample(5)], [sample(0), sample(1), sample(10)]):
            with self.subTest(count=len(records)):
                result = assess(series(records), '2026-12-04T10:11:00+00:00')
                self.assertEqual(result['state'], 'more_spaced_checks_needed')
                self.assertFalse(result['automatic_removal_allowed'])

    def test_mixed_failures_and_unverified_egress_are_inconclusive(self):
        for change in ('denial', 'redirect', 'unstable', 'same_egress'):
            records = [sample(0), sample(5), sample(10)]
            if change == 'denial':
                records[1]['observations'][0]['attempts'][0]['http_status'] = 403
            elif change == 'redirect':
                records[1]['observations'][0]['attempts'][0]['redirect_host'] = 'other.example.com'
            elif change == 'unstable':
                records[1]['observations'][1]['egress_stable'] = False
            else:
                records[1]['egress_distinct'] = False
            with self.subTest(change=change):
                result = assess(series(records), '2026-12-04T10:11:00+00:00')
                self.assertEqual(result['state'], 'inconclusive')
                self.assertFalse(result['series_reviewable'])

    def test_stale_future_or_different_targets_do_not_qualify(self):
        records = [sample(0), sample(5), sample(10)]
        self.assertEqual(assess(series(records), '2026-12-06T10:00:00+00:00')['state'], 'stale_or_future')
        self.assertEqual(assess(series(records), '2026-12-04T10:09:00+00:00')['state'], 'stale_or_future')
        changed = copy.deepcopy(records)
        changed[-1]['target_address'] = '1.1.1.1'
        with self.assertRaises(ValueError):
            assess(series(changed), '2026-12-04T10:11:00+00:00')

    def test_ru_and_too_short_observation_threshold_are_rejected(self):
        records = [sample(0), sample(5), sample(10)]
        for item in records:
            item['domain'] = 'example.ru'
        with self.assertRaises(ValueError):
            assess(series(records), '2026-12-04T10:11:00+00:00')
        with self.assertRaises(ValueError):
            assess(series([sample(0)]), '2026-12-04T10:11:00+00:00', spacing_seconds=1)
