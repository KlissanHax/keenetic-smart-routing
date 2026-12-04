import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from confirmation_history import combine
from dashboard import read_confirmation


def item(time, direct):
    return {'domain': 'example.com', 'started_at': time, 'target_address': '8.8.8.8',
            'automatic_route_change': False, 'egress_distinct': True,
            'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': direct}]},
                             {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': 200}]}]}


def series(*comparisons):
    return {'network_changes': False, 'automatically_approved': False, 'error_type': None,
            'context_label': 'home',
            'review': {'network_changes': False, 'automatically_approved': False, 'blocking_confirmed': False},
            'comparisons': list(comparisons)}


class ConfirmationHistoryTests(unittest.TestCase):
    def test_prior_recovery_is_not_forgotten_by_a_later_failure_series(self):
        recovered = series(item('2026-01-01T10:00:00+00:00', 200))
        later = series(item('2026-01-01T10:05:00+00:00', 403), item('2026-01-01T10:10:00+00:00', 403))
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = combine([recovered, later], 300, 3600, '2026-01-01T10:11:00+00:00')
        self.assertEqual(result['review']['state'], 'inconclusive')
        self.assertEqual(result['review']['last_first_interface_root_2xx_at'], '2026-01-01T10:00:00+00:00')
        self.assertFalse(result['automatically_approved'])
        self.assertFalse(result['network_changes'])

    def test_latest_recovery_and_stale_history_are_visible(self):
        entries = [series(item('2026-01-01T10:00:00+00:00', 403)),
                   series(item('2026-01-01T10:05:00+00:00', 200))]
        self.assertEqual(combine(entries, 300, 3600, '2026-01-01T10:06:00+00:00')['review']['state'],
                         'first_interface_root_responded_latest')
        self.assertEqual(combine(entries, 300, 3600, '2026-01-01T12:06:00+00:00')['review']['state'], 'stale_history')

    def test_duplicate_mismatched_and_incomplete_histories_are_refused(self):
        original = series(item('2026-01-01T10:00:00+00:00', 403))
        duplicate = copy.deepcopy(original)
        mismatch = series(item('2026-01-01T10:05:00+00:00', 403))
        mismatch['comparisons'][0]['target_address'] = '1.1.1.1'
        incomplete = copy.deepcopy(mismatch)
        incomplete['error_type'] = 'TimeoutExpired'
        fabricated_network = copy.deepcopy(original)
        fabricated_network['review']['same_network_verified'] = True
        missing_state = copy.deepcopy(original)
        del missing_state['error_type']
        for entries in ([original, duplicate], [original, mismatch], [original, incomplete], [missing_state], [fabricated_network]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                combine(entries, 300, 3600, '2026-01-01T10:06:00+00:00')

    def test_multiple_series_need_matching_explicit_context(self):
        first = series(item('2026-01-01T10:00:00+00:00', 403))
        second = series(item('2026-01-01T10:05:00+00:00', 403))
        for value in (None, 'friend', 'bad label'):
            second['context_label'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                combine([first, second], 300, 3600, '2026-01-01T10:06:00+00:00')
        second['context_label'] = 'home'
        self.assertEqual(combine([first, second], 300, 3600, '2026-01-01T10:06:00+00:00')['context_label'], 'home')

    def test_oversized_combined_history_is_rejected_without_truncating(self):
        first = series(item('2026-01-01T10:00:00+00:00', 403))
        second = series(item('2026-01-01T10:05:00+00:00', 403))
        first['comparisons'][0]['extra'] = 'x' * 34000
        second['comparisons'][0]['extra'] = 'x' * 34000
        with self.assertRaises(ValueError):
            combine([first, second], 300, 3600, '2026-01-01T10:06:00+00:00')

    def test_cli_writes_new_private_file_without_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'first.json').write_text(json.dumps(series(item('2026-01-01T10:00:00+00:00', 200))), encoding='utf-8')
            command = [sys.executable, 'confirmation_history.py', str(root / 'first.json'),
                       '--gap-seconds', '300', '--max-age-seconds', '3600', '--out', str(root / 'history.json')]
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            data = (root / 'history.json').read_bytes()
            self.assertFalse(json.loads(data)['automatically_approved'])
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertEqual((root / 'history.json').read_bytes(), data)

    def test_long_history_is_accepted_by_panel_and_recomputed(self):
        now = datetime.now(timezone.utc)
        observations = [item((now - timedelta(minutes=delta)).isoformat(), status)
                        for delta, status in ((15, 200), (10, 403), (5, 403), (1, 403))]
        history = combine([series(*observations[:2]), series(*observations[2:])],
                          300, 3600, now.isoformat())
        history['review']['state'] = 'repeated_difference_manual_review'  # Do not trust stored conclusion.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'history.json'
            path.write_text(json.dumps(history), encoding='utf-8')
            result = read_confirmation(path)
        self.assertEqual(result['comparison_count'], 4)
        self.assertEqual(result['state'], 'inconclusive')
        self.assertFalse(result['blocking_confirmed'])
