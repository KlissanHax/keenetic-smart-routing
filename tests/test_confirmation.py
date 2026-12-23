import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from confirmation import evaluate as evaluate_history


def evaluate(records, gap, now='2026-12-03T10:06:00+00:00', age=3600):
    return evaluate_history(records, gap, now, age)


def sample(time, direct=403, vpn=200):
    return {'domain': 'example.com', 'started_at': time, 'target_address': '8.8.8.8',
            'automatic_route_change': False, 'egress_distinct': True,
            'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': direct}]},
                             {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': vpn}]}]}


class ConfirmationTests(unittest.TestCase):
    def test_browser_challenge_does_not_count_as_denial_or_success(self):
        from control_review import healthy_pair
        for direct, vpn, challenged in ((403, 200, 0), (200, 200, 0), (403, 200, 1)):
            rows = [sample('2026-12-03T10:%02d:00+00:00' % n, direct, vpn) for n in (0, 5, 10)]
            for row in rows:
                row['observations'][challenged]['attempts'][0]['browser_challenge'] = True
                self.assertFalse(healthy_pair(row))
            self.assertEqual(evaluate(rows, 300, '2026-12-03T10:11:00+00:00')['state'], 'inconclusive')

    def test_path_error_overrides_stale_attempts(self):
        for index in (0, 1):
            for attempt in ({'http_status': 403}, {'error': 'TimeoutError'}):
                row = sample('2026-12-03T10:05:00+00:00')
                row['observations'][0]['attempts'] = [attempt]
                row['observations'][index]['error'] = 'BindingUnverified'
                self.assertEqual(evaluate([row], 300)['state'], 'inconclusive')

    def test_persistence_requires_recent_three_spaced_failures(self):
        now = '2026-12-03T11:00:00+00:00'
        def hint(minutes, gap=60):
            entries = [sample('2026-12-03T10:%02d:00+00:00' % n) for n in minutes]
            return evaluate(entries, gap, now, 7200)['persistence_hint']
        self.assertEqual(hint([50, 55]), 'insufficient_samples')
        self.assertEqual(hint([45, 50, 55]), 'persistent_http_denial')
        self.assertEqual(hint([45, 50, 55], 600), 'too_close')
        self.assertEqual(hint([45, 54, 55]), 'too_close')
        self.assertEqual(hint([1, 6, 11]), 'repeat_after_delay')

    def test_persistence_separates_transport_denial_and_recovery(self):
        entries = [sample('2026-12-03T10:%02d:00+00:00' % n) for n in (0, 5, 10)]
        for row in entries:
            row['observations'][0]['attempts'] = [{'error': 'ConnectionResetError'}]
        now = '2026-12-03T10:11:00+00:00'
        review = evaluate(entries, 300, now)
        self.assertEqual(review['persistence_hint'], 'persistent_transport_failure')
        self.assertFalse(review['blocking_confirmed'])
        entries[-1]['observations'][0]['attempts'] = [{'http_status': 200}]
        self.assertEqual(evaluate(entries, 300, now)['persistence_hint'], 'latest_responded')

    def test_cli_reviews_saved_comparisons_without_writes(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = sample((now - timedelta(minutes=6)).isoformat())
            second = sample((now - timedelta(minutes=1)).isoformat())
            (root / 'first.json').write_text(json.dumps(first), encoding='utf-8')
            (root / 'second.json').write_text(json.dumps(second), encoding='utf-8')
            result = subprocess.run([sys.executable, 'confirmation.py', str(root / 'first.json'),
                                     str(root / 'second.json'), '--gap-seconds', '300',
                                     '--max-age-seconds', '3600'], capture_output=True, check=True)
            self.assertEqual(json.loads(result.stdout)['state'], 'repeated_difference_manual_review')
            self.assertEqual({p.name for p in root.iterdir()}, {'first.json', 'second.json'})

    def test_cli_report_is_new_file_and_never_overwrites(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'first.json').write_text(json.dumps(sample((now - timedelta(minutes=6)).isoformat())), encoding='utf-8')
            (root / 'second.json').write_text(json.dumps(sample((now - timedelta(minutes=1)).isoformat())), encoding='utf-8')
            command = [sys.executable, 'confirmation.py', str(root / 'first.json'), str(root / 'second.json'),
                       '--gap-seconds', '300', '--max-age-seconds', '3600', '--out', str(root / 'review.json')]
            subprocess.run(command, capture_output=True, check=True)
            report = (root / 'review.json').read_bytes()
            self.assertEqual(json.loads(report)['state'], 'repeated_difference_manual_review')
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertEqual((root / 'review.json').read_bytes(), report)

    def setUp(self):
        self.first = sample('2026-12-03T10:00:00+00:00')
        self.later = sample('2026-12-03T10:05:00+00:00')

    def test_multicast_target_never_becomes_a_review(self):
        self.first['target_address'] = '224.0.0.1'
        self.later['target_address'] = '224.0.0.1'
        with self.assertRaises(ValueError):
            evaluate([self.first, self.later], 300)

    def test_spaced_differences_require_manual_review_only(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network')), \
             patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS')):
            result = evaluate([self.first, self.later], 300)
        self.assertEqual(result['state'], 'repeated_difference_manual_review')
        self.assertFalse(result['blocking_confirmed'])
        self.assertFalse(result['target_route_verified'])
        self.assertFalse(result['service_content_verified'])
        self.assertFalse(result['same_network_verified'])
        self.assertFalse(result['first_is_direct_verified'])
        self.assertEqual(result['target_address'], '8.8.8.8')
        self.assertFalse(result['automatically_approved'])
        self.assertFalse(result['network_changes'])
        self.assertIsNone(result['last_first_interface_root_2xx_at'])
        self.assertEqual(result['failure_kind'], 'http_denied')
        self.assertEqual([item['first_outcome'] for item in result['evidence']], ['http_denied', 'http_denied'])
        self.assertEqual(result['evidence'][0]['first_statuses'], [403])

    def test_repeated_transport_errors_only_become_manual_review(self):
        for item in (self.first, self.later):
            item['observations'][0]['attempts'] = [{'error': 'TimeoutError'}]
        result = evaluate([self.first, self.later], 300)
        self.assertEqual(result['state'], 'repeated_difference_manual_review')
        self.assertEqual(result['failure_kind'], 'transport_error')
        self.assertEqual(result['evidence'][0]['first_error_types'], ['TimeoutError'])
        self.assertFalse(result['blocking_confirmed'])
        self.assertFalse(result['automatically_approved'])

    def test_mixed_failure_kinds_and_certificate_errors_are_inconclusive(self):
        self.later['observations'][0]['attempts'] = [{'error': 'TimeoutError'}]
        self.assertEqual(evaluate([self.first, self.later], 300)['state'], 'inconclusive')
        for item in (self.first, self.later):
            item['observations'][0]['attempts'] = [{'error': 'SSLCertVerificationError'}]
        result = evaluate([self.first, self.later], 300)
        self.assertEqual(result['state'], 'inconclusive')
        self.assertEqual(result['evidence'][0]['first_error_types'], ['SSLCertVerificationError'])

    def test_mixed_transport_errors_and_http_denials_are_inconclusive(self):
        self.first['observations'][0]['attempts'] = [{'error': 'TimeoutError'}]
        self.later['observations'][0]['attempts'] = [{'error': 'ConnectionResetError'}]
        self.assertEqual(evaluate([self.first, self.later], 300)['state'], 'inconclusive')
        self.first['observations'][0]['attempts'] = [{'error': 'TimeoutError'}, {'error': 'ConnectionResetError'}]
        self.later['observations'][0]['attempts'] = [{'error': 'TimeoutError'}]
        self.assertEqual(evaluate([self.first, self.later], 300)['state'], 'inconclusive')
        self.first['observations'][0]['attempts'] = [{'http_status': 403}]
        self.later['observations'][0]['attempts'] = [{'http_status': 451}]
        self.assertEqual(evaluate([self.first, self.later], 300)['state'], 'inconclusive')

    def test_recent_recovery_overrides_historical_failures(self):
        self.later['observations'][0]['attempts'] = [{'http_status': 200}]
        self.later['observations'][1]['attempts'] = [{'error': 'TimeoutError'}]
        result = evaluate([self.first, self.later], 300)
        self.assertEqual(result['state'], 'first_interface_root_responded_latest')
        self.assertEqual(result['last_first_interface_root_2xx_at'], self.later['started_at'])

    def test_old_or_future_history_is_not_an_active_candidate(self):
        self.assertEqual(evaluate([self.first, self.later], 1, age=30)['state'], 'stale_history')
        self.assertEqual(evaluate([self.first, self.later], 60, age=120)['state'], 'stale_history')
        with self.assertRaises(ValueError):
            evaluate([self.first, self.later], 300, age=120)
        self.assertEqual(evaluate([self.first, self.later], 300, now='2026-12-03T10:04:00+00:00')['state'],
                         'inconclusive_future_timestamp')

    def test_failures_too_close_do_not_meet_spacing(self):
        result = evaluate([self.first, self.later], 301)
        self.assertEqual(result['state'], 'waiting_for_spacing')
        self.assertEqual(result['next_check_not_before'], '2026-12-03T10:10:01+00:00')

    def test_no_retry_suggested_if_oldest_result_expires_before_it(self):
        later = sample('2026-12-03T10:04:59+00:00')
        result = evaluate([self.first, later], 300, now='2026-12-03T10:05:00+00:00', age=300)
        self.assertEqual(result['state'], 'inconclusive')
        self.assertIsNone(result['next_check_not_before'])
        self.assertFalse(result['automatically_approved'])
        self.assertEqual(evaluate([self.first], 1)['state'], 'waiting_for_spacing')

    def test_unstable_or_incomplete_egress_is_inconclusive(self):
        for variant in ('egress', 'error', 'redirect'):
            later = copy.deepcopy(self.later)
            if variant == 'egress':
                later['egress_distinct'] = None
            elif variant == 'error':
                later['observations'][0]['attempts'] = [{'error': 'TimeoutError'}]
            else:
                later['observations'][0]['attempts'][0]['redirect_host'] = 'else.example'
            with self.subTest(variant=variant):
                self.assertEqual(evaluate([self.first, later], 1)['state'], 'inconclusive')

    def test_last_success_must_have_a_stable_first_interface(self):
        self.later['observations'][0]['attempts'] = [{'http_status': 200}]
        self.later['observations'][0]['egress_stable'] = False
        self.assertEqual(evaluate([self.first, self.later], 1)['state'], 'inconclusive')

    def test_prior_success_then_later_denial_is_not_consistent_evidence(self):
        self.first['observations'][0]['attempts'] = [{'http_status': 200}]
        self.assertEqual(evaluate([self.first, self.later], 1)['state'], 'inconclusive')

    def test_both_interfaces_failing_do_not_start_a_retry_candidate(self):
        self.first['observations'][0]['attempts'] = [{'http_status': 503}]
        self.first['observations'][1]['attempts'] = [{'http_status': 503}]
        self.assertEqual(evaluate([self.first], 1)['state'], 'inconclusive')

    def test_target_interface_ru_and_duplicate_time_are_rejected(self):
        for key, value in (('domain', 'site.ru'), ('target_address', '1.1.1.1'),
                           ('started_at', self.first['started_at'])):
            changed = copy.deepcopy(self.later)
            changed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                evaluate([self.first, changed], 1)
        changed = copy.deepcopy(self.later)
        changed['observations'][1]['interface'] = 'other'
        with self.assertRaises(ValueError):
            evaluate([self.first, changed], 1)
        changed['observations'][1]['interface'] = '<script>'
        with self.assertRaises(ValueError):
            evaluate([self.first, changed], 1)
