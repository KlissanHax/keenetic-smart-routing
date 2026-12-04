import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from verify_import import verify


def snapshot():
    return {'network_changes': False, 'source_commands': ['show sc object-group fqdn', 'show sc dns-proxy route'], 'groups': [
        {'name': 'vpn', 'entries': ['existing.example'], 'excluded_entries': [],
         'routes': [{'interface': 'Wireguard0'}]},
        {'name': 'other', 'entries': [], 'excluded_entries': [], 'routes': []}]}


class VerifyImportTests(unittest.TestCase):
    def test_unknown_or_mixed_sources_never_authorize_rollback_candidates(self):
        before = snapshot()
        after = copy.deepcopy(before)
        after['groups'][0]['entries'].append('new.example')
        for commands in (None, ['show rc object-group fqdn', 'show rc dns-proxy route']):
            after['source_commands'] = commands
            result = verify(before, after, 'vpn', ['new.example'])
            self.assertTrue(result['expected_dns_lists_match'])
            self.assertFalse(result['snapshot_sources_match'])
            self.assertFalse(result['rollback_candidates_allowed_by_snapshots'])

    def test_exact_expected_change_including_existing_name(self):
        before = snapshot()
        after = copy.deepcopy(before)
        after['groups'][0]['entries'].append('new.example')
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = verify(before, after, 'vpn', ['existing.example', 'new.example'])
        self.assertTrue(result['expected_dns_lists_match'])
        self.assertTrue(result['new_entries_seen_in_snapshot'])
        self.assertEqual(result['expected_additions'], ['new.example'])
        self.assertEqual(result['already_present_exact'], ['existing.example'])
        self.assertFalse(result['actual_route_verified'])
        self.assertFalse(result['network_changes'])

    def test_unexpected_changes_or_ru_are_visible(self):
        before = snapshot()
        after = copy.deepcopy(before)
        after['groups'][0]['entries'].extend(['new.example', 'service.ru'])
        after['groups'][1]['routes'].append({'interface': 'eth3'})
        result = verify(before, after, 'vpn', ['new.example'])
        self.assertFalse(result['expected_dns_lists_match'])
        self.assertEqual(result['ru_entries_in_target'], ['service.ru'])
        self.assertFalse(result['no_ru_in_target_snapshot'])
        self.assertEqual(len(result['observed_changes']), 2)

    def test_existing_entry_does_not_claim_a_new_import(self):
        result = verify(snapshot(), snapshot(), 'vpn', ['existing.example'])
        self.assertTrue(result['expected_dns_lists_match'])
        self.assertFalse(result['new_entries_seen_in_snapshot'])
        self.assertEqual(result['expected_additions'], [])

    def test_ru_or_invalid_group_is_rejected(self):
        for group, names in [('vpn', ['site.ru']), ('missing', ['new.example']),
                             ('vpn', ['new.example', 'new.example'])]:
            with self.subTest(group=group, names=names), self.assertRaises(ValueError):
                verify(snapshot(), snapshot(), group, names)

    def test_existing_ru_is_reported_even_if_requested_change_matches(self):
        before = snapshot()
        before['groups'][0]['entries'].append('existing.ru')
        after = copy.deepcopy(before)
        after['groups'][0]['entries'].append('new.example')
        result = verify(before, after, 'vpn', ['new.example'])
        self.assertTrue(result['expected_dns_lists_match'])
        self.assertFalse(result['no_ru_in_target_snapshot'])
        self.assertEqual(result['ru_entries_in_target'], ['existing.ru'])
        self.assertEqual(result['ru_in_groups_with_dns_routes'], [{'group': 'vpn', 'entries': ['existing.ru']}])

    def test_cli_compares_synthetic_snapshots_without_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before, after = root / 'before.json', root / 'after.json'
            old = snapshot()
            new = copy.deepcopy(old)
            new['groups'][0]['entries'].append('new.example')
            before.write_text(json.dumps(old), encoding='utf-8')
            after.write_text(json.dumps(new), encoding='utf-8')
            result = subprocess.run([sys.executable, 'verify_import.py', str(before), str(after),
                                     '--group', 'vpn', 'new.example'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.assertTrue(json.loads(result.stdout)['expected_dns_lists_match'])
            self.assertEqual(sorted(path.name for path in root.iterdir()), ['after.json', 'before.json'])
