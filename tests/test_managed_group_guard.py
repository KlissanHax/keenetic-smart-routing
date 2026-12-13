import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from managed_group_guard import inspect, inspect_candidate


def manifest():
    return {'version': 1, 'group': 'scanner', 'interface': 'Wireguard0', 'entries': ['example.com']}


def snapshot(time):
    return {'created_at': time, 'network_changes': False,
            'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
            'groups': [{'name': 'scanner', 'entries': ['example.com'], 'excluded_entries': [],
                        'routes': [{'interface': 'Wireguard0'}]}]}


class ManagedGroupGuardTests(unittest.TestCase):
    def setUp(self):
        self.first = snapshot('2026-01-01T10:00:00+00:00')
        self.second = snapshot('2026-01-01T10:01:00+00:00')

    def test_exclusions_fill_the_remaining_rows(self):
        for state in (self.first, self.second):
            state['groups'][0]['excluded_entries'] = ['x%d.example' % n for n in range(299)]
        review = inspect_candidate(manifest(), self.first, self.second, 'new.example')
        self.assertIn('assumed_group_capacity_reached', review['blockers'])

    def test_candidate_checks_overlap_without_approving_or_exposing_name(self):
        other = {'name': 'user', 'entries': ['x.com'], 'excluded_entries': ['blocked.example.com'], 'routes': []}
        self.first['groups'].append(other)
        self.second['groups'].append(other)
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = inspect_candidate(manifest(), self.first, self.second, 'yandex.com')
        self.assertIn('candidate_textual_overlap_requires_review', result['blockers'])
        self.assertIn('candidate_shared_ip_effects_not_verified', result['blockers'])
        self.assertFalse(result['ready_to_apply'])
        self.assertNotIn('yandex.com', str(result))
        exclusion = inspect_candidate(manifest(), self.first, self.second, 'blocked.example.com')
        self.assertIn('candidate_exclusion_requires_review', exclusion['blockers'])

    def test_candidate_rejects_ru_and_marks_existing_or_broad_scope(self):
        for name in ('example.ru', 'hidden.onion', 'UPPER.example.com'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                inspect_candidate(manifest(), self.first, self.second, name)
        result = inspect_candidate(manifest(), self.first, self.second, 'example.com')
        self.assertIn('candidate_already_present', result['blockers'])
        self.assertIn('candidate_textual_overlap_requires_review', result['blockers'])
        cloud = inspect_candidate(manifest(), self.first, self.second, 'cloudfront.net')
        self.assertIn('candidate_shared_platform_requires_review', cloud['blockers'])
        gaming = inspect_candidate(manifest(), self.first, self.second, 'bungie.net')
        self.assertIn('candidate_game_scope_requires_review', gaming['blockers'])

    def test_candidate_overlap_check_has_a_separate_bound(self):
        with patch('managed_group_guard.MAX_OTHER_ENTRIES', 0):
            result = inspect_candidate(manifest(), self.first, self.second, 'candidate.com')
        self.assertIn('candidate_overlap_review_limit_exceeded', result['blockers'])
        self.assertIsNone(result['candidate_overlap_groups'])
        self.assertFalse(result['ready_to_apply'])

    def test_equal_snapshots_never_allow_mutation_or_claim_ownership(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = inspect(manifest(), self.first, self.second)
        self.assertTrue(result['snapshots_textually_equal'])
        self.assertEqual(result['extra_entries'], 0)
        self.assertIn('declaration_ownership_not_verified', result['blockers'])
        self.assertIn('snapshot_device_identity_not_verified', result['blockers'])
        self.assertIn('automatic_write_not_implemented', result['blockers'])
        self.assertFalse(result['ready_to_apply'])
        self.assertFalse(result['network_changes'])
        self.assertNotIn('example.com', str(result))

    def test_user_change_or_unexpected_entry_is_flagged(self):
        self.second['groups'][0]['entries'].append('other.example')
        result = inspect(manifest(), self.first, self.second)
        self.assertIn('configuration_changed_between_snapshots', result['blockers'])
        self.assertIn('declared_entries_differ', result['blockers'])
        self.assertEqual(result['extra_entries'], 1)
        self.assertNotIn('other.example', str(result))

    def test_ru_extra_is_never_accepted_as_managed_content(self):
        self.first['groups'][0]['entries'].append('example.ru')
        self.second['groups'][0]['entries'].append('example.ru')
        result = inspect(manifest(), self.first, self.second)
        self.assertIn('declared_entries_differ', result['blockers'])
        bad = manifest()
        bad['entries'].append('example.ru')
        with self.assertRaises(ValueError):
            inspect(bad, self.first, self.second)

    def test_missing_group_ambiguous_routes_and_exclusions_are_blockers(self):
        self.second['groups'][0]['routes'].append({'interface': 'Ethernet0'})
        self.second['groups'][0]['excluded_entries'].append('child.example.com')
        result = inspect(manifest(), self.first, self.second)
        self.assertIn('declared_interface_not_unique', result['blockers'])
        self.assertIn('group_has_exclusions_requiring_review', result['blockers'])
        other = manifest()
        other['group'] = 'missing'
        self.assertIn('declared_group_not_in_snapshot', inspect(other, self.first, self.second)['blockers'])

    def test_possible_overlap_with_other_groups_is_reported_without_names(self):
        other = {'name': 'user', 'entries': ['COM.'], 'excluded_entries': ['child.example.com'], 'routes': []}
        self.first['groups'].append(other)
        self.second['groups'].append(other)
        result = inspect(manifest(), self.first, self.second)
        self.assertIn('cross_group_textual_overlap', result['blockers'])
        self.assertEqual(result['cross_group_textual_overlaps'], 2)
        self.assertNotIn('child.example.com', str(result))

    def test_large_cross_group_review_is_bounded_and_inconclusive(self):
        other = {'name': 'user', 'entries': ['other.example'], 'excluded_entries': [], 'routes': []}
        self.first['groups'].append(other)
        self.second['groups'].append(other)
        with patch('managed_group_guard.MAX_OVERLAP_COMPARISONS', 0):
            result = inspect(manifest(), self.first, self.second)
        self.assertIn('cross_group_review_limit_exceeded', result['blockers'])
        self.assertIsNone(result['cross_group_textual_overlaps'])
        self.assertFalse(result['ready_to_apply'])

    def test_many_other_entries_are_bounded_even_for_empty_managed_group(self):
        empty = manifest()
        empty['entries'] = []
        self.first['groups'][0]['entries'] = []
        self.second['groups'][0]['entries'] = []
        other = {'name': 'user', 'entries': ['other.example'], 'excluded_entries': [], 'routes': []}
        self.first['groups'].append(other)
        self.second['groups'].append(other)
        with patch('managed_group_guard.MAX_OTHER_ENTRIES', 0):
            result = inspect(empty, self.first, self.second)
        self.assertIn('cross_group_review_limit_exceeded', result['blockers'])
        self.assertIsNone(result['cross_group_textual_overlaps'])
        self.assertIsNone(result['cross_group_ip_entries'])

    def test_ip_and_subnet_entries_are_flagged_without_exposing_them(self):
        other = {'name': 'user', 'entries': ['8.8.8.8', '1.1.1.0/24'], 'excluded_entries': [], 'routes': []}
        self.first['groups'].append(other)
        self.second['groups'].append(other)
        result = inspect(manifest(), self.first, self.second)
        self.assertIn('cross_group_ip_entries_not_checked', result['blockers'])
        self.assertEqual(result['cross_group_ip_entries'], 2)
        self.assertNotIn('8.8.8.8', str(result))

    def test_saved_or_bad_time_metadata_is_not_running_proof(self):
        self.second['source_commands'] = ['show sc object-group fqdn', 'show sc dns-proxy route']
        self.second['created_at'] = self.first['created_at']
        result = inspect(manifest(), self.first, self.second)
        self.assertIn('running_snapshot_sources_unverified', result['blockers'])
        self.assertIn('snapshot_time_order_unverified', result['blockers'])
        self.assertFalse(result['ready_to_apply'])

    def test_invalid_declaration_does_not_normalize_or_deduplicate_silently(self):
        for entries in (['EXAMPLE.COM'], ['example.com', 'example.com'], ['router.local'], ['x'] * 301):
            invalid = manifest()
            invalid['entries'] = entries
            with self.subTest(entries=entries[:2]), self.assertRaises(ValueError):
                inspect(invalid, self.first, self.second)

    def test_cli_inspects_local_inputs_without_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, value in (('manifest.json', manifest()), ('one.json', self.first), ('two.json', self.second)):
                (root / name).write_text(json.dumps(value), encoding='utf-8')
            result = subprocess.run([sys.executable, 'managed_group_guard.py', str(root / 'manifest.json'),
                                     str(root / 'one.json'), str(root / 'two.json')], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertFalse(json.loads(result.stdout)['ready_to_apply'])
            self.assertEqual(sorted(p.name for p in root.iterdir()), ['manifest.json', 'one.json', 'two.json'])
