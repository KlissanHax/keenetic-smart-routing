import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from mutation_audit import audit


def snapshot(time):
    return {'created_at': time, 'network_changes': False,
            'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
            'groups': [{'name': 'scanner', 'entries': [], 'excluded_entries': [],
                        'routes': [{'interface': 'Wireguard0'}]}]}


class MutationAuditTests(unittest.TestCase):
    def setUp(self):
        self.before = snapshot('2026-01-01T10:00:00+00:00')
        self.after = snapshot('2026-01-01T10:01:00+00:00')

    def test_error_after_possible_success_is_not_retried_or_rolled_back(self):
        self.after['groups'][0]['entries'].append('example.com')
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = audit(self.before, self.after, 'scanner', 'example.com', 'error')
        self.assertEqual(result['state'], 'expected_text_change_observed_after_error')
        self.assertFalse(result['retry_allowed'])
        self.assertFalse(result['automatic_rollback_allowed'])
        self.assertFalse(result['live_state_verified'])
        self.assertFalse(result['actual_route_verified'])
        self.assertFalse(result['network_changes'])

    def test_success_or_unknown_result_never_claims_actual_route(self):
        self.after['groups'][0]['entries'].append('example.com')
        for value in ('success', 'unknown'):
            result = audit(self.before, self.after, 'scanner', 'example.com', value)
            self.assertEqual(result['state'], 'expected_text_change_observed_after_' +
                             ('unknown_result' if value == 'unknown' else value))
            self.assertFalse(result['automatically_approved'])
            self.assertFalse(result['retry_allowed'])

    def test_no_change_missing_state_or_concurrent_edit_never_allows_retry(self):
        cases = [(None, 'post_state_unavailable'), (self.after, 'no_text_change_observed')]
        concurrent = copy.deepcopy(self.after)
        concurrent['groups'][0]['entries'] = ['example.com', 'other.example']
        cases.append((concurrent, 'unexpected_text_changes'))
        for after, expected in cases:
            with self.subTest(expected=expected):
                result = audit(self.before, after, 'scanner', 'example.com', 'error')
                self.assertEqual(result['state'], expected)
                self.assertFalse(result['retry_allowed'])
                self.assertFalse(result['automatic_rollback_allowed'])

    def test_sources_and_time_must_match_before_interpretation(self):
        self.after['groups'][0]['entries'].append('example.com')
        self.after['source_commands'] = ['show sc object-group fqdn', 'show sc dns-proxy route']
        self.assertEqual(audit(self.before, self.after, 'scanner', 'example.com', 'success')['state'],
                         'snapshots_not_comparable')
        self.after['source_commands'] = self.before['source_commands']
        self.after['created_at'] = self.before['created_at']
        self.assertEqual(audit(self.before, self.after, 'scanner', 'example.com', 'success')['state'],
                         'snapshots_not_comparable')

    def test_ru_existing_and_invalid_result_are_rejected(self):
        for domain, result in (('example.ru', 'success'), ('EXAMPLE.COM', 'success'), ('example.com', 'bad')):
            with self.subTest(domain=domain, result=result), self.assertRaises(ValueError):
                audit(self.before, self.after, 'scanner', domain, result)
        self.before['groups'][0]['entries'].append('example.com')
        with self.assertRaises(ValueError):
            audit(self.before, self.after, 'scanner', 'example.com', 'success')

    def test_cli_prints_no_private_names_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'before.json').write_text(json.dumps(self.before), encoding='utf-8')
            (root / 'after.json').write_text(json.dumps(self.after), encoding='utf-8')
            result = subprocess.run([sys.executable, 'mutation_audit.py', str(root / 'before.json'),
                                     '--after', str(root / 'after.json'), '--group', 'scanner',
                                     '--domain', 'example.com', '--result', 'error'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(json.loads(result.stdout)['state'], 'no_text_change_observed')
            self.assertNotIn(b'example.com', result.stdout)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ['after.json', 'before.json'])
