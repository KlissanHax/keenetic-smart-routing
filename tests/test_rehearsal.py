import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from manual_apply import prepare, proposal
from rehearsal import rehearse


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        self.data = {'network_changes': False, 'groups': [
            {'name': 'vpn', 'entries': ['keep.example'], 'excluded_entries': ['skip.example'],
             'routes': [{'interface': 'WG'}]},
            {'name': 'different', 'entries': ['other.example'], 'excluded_entries': [], 'routes': []}]}
        self.proposal = proposal(prepare(self.data, 'vpn', 'WG', 'new.example'))

    def test_complete_rehearsal_only_changes_temporary_copies(self):
        original = copy.deepcopy(self.data)
        with tempfile.TemporaryDirectory() as work, patch('tempfile.tempdir', work), \
                patch('subprocess.run', side_effect=AssertionError), patch('subprocess.Popen', side_effect=AssertionError):
            result = rehearse(self.data, self.proposal)
            self.assertEqual(list(Path(work).iterdir()), [])
        self.assertEqual(self.data, original)
        self.assertEqual([result[k] for k in ('before_rows', 'added_rows', 'restored_rows')], [2, 3, 2])
        self.assertTrue(result['return_verified_on_copy'])
        self.assertFalse(result['actual_route_verified'])
        self.assertTrue(result['simulated'])
        self.assertFalse(result['network_changes'])
        self.assertFalse(result['automatically_approved'])

    def test_invalid_or_stale_input_never_starts_simulation(self):
        with patch('rehearsal.apply') as apply:
            for changed in (dict(self.proposal, domain='bad.ru'), dict(self.proposal, command='anything')):
                with self.assertRaises(ValueError):
                    rehearse(self.data, changed)
            self.data['groups'][1]['entries'].append('changed.example')
            with self.assertRaises(ValueError):
                rehearse(self.data, self.proposal)
            apply.assert_not_called()

    def test_invalid_receipt_leaves_no_temporary_snapshots(self):
        with tempfile.TemporaryDirectory() as work, patch('tempfile.tempdir', work), \
                patch('rehearsal.read_receipt', return_value={}), self.assertRaises(ValueError):
            try:
                rehearse(self.data, self.proposal)
            finally:
                self.assertEqual(list(Path(work).iterdir()), [])
