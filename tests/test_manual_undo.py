from contextlib import nullcontext
import json
from pathlib import Path
import tempfile
import unittest

from inventory_diff import dns_configuration_revision as revision
from manual_apply import apply, undo, undo_plan


class UndoTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.original = {'network_changes': False, 'groups': [
            {'name': 'vpn', 'entries': ['keep.example'], 'excluded_entries': [],
             'routes': [{'interface': 'WG'}]}]}
        self.current = json.loads(json.dumps(self.original))
        self.current['groups'][0]['entries'].append('added.example')
        self.params = ('vpn', 'WG', 'added.example')
        states = iter([self.original] * 3 + [self.current, self.original] + [self.current] * 3)
        result = apply(*self.params, revision(self.original), self.directory / 'before',
                       read=lambda **_: next(states), command=lambda _: True, lock=nullcontext)
        self.receipt = result['receipt']

    def test_round_trip(self):
        plan = undo_plan(self.original, self.current, self.receipt, *self.params)
        self.assertEqual(plan['operation'], 'remove')
        calls = []
        states = iter([self.current] * 3 + [self.original, self.current] + [self.original] * 3)
        backup = self.directory / 'undo'
        result = undo(self.original, self.receipt, *self.params, plan['dns_configuration_revision'], backup,
                      read=lambda **_: next(states), command=lambda cmd: calls.append(cmd) or True, lock=nullcontext)
        self.assertEqual(json.loads(backup.read_text()), self.current)
        self.assertEqual(calls, ['object-group fqdn vpn no include added.example', 'system configuration save'])
        self.assertEqual(result['verified_revision'], revision(self.original))
        self.assertNotIn('receipt', result)

    def test_reject_conflicts_even_with_matching_hash(self):
        self.current['groups'][0]['entries'].append('other.example')
        with self.assertRaisesRegex(ValueError, 'unexpected changes'):
            undo_plan(self.original, self.current, dict(self.receipt, after=revision(self.current)), *self.params)

    def test_reject_mismatch_and_preexisting(self):
        for key in self.receipt:
            with self.subTest(key=key), self.assertRaises(ValueError):
                undo_plan(self.original, self.current, dict(self.receipt, **{key: 'wrong'}), *self.params)
        with self.assertRaisesRegex(ValueError, 'pre-existing'):
            undo_plan(self.current, self.current, self.receipt, *self.params)

    def test_stale_preview_never_writes(self):
        target = self.directory / 'undo'
        with self.assertRaisesRegex(ValueError, 'stale'):
            undo(self.original, self.receipt, *self.params, revision(self.original), target,
                 read=lambda **_: self.current, command=self.fail, lock=nullcontext)
        self.assertFalse(target.exists())
