from contextlib import nullcontext
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from unittest.mock import patch
import json
from pathlib import Path
import tempfile
import unittest

from inventory_diff import dns_configuration_revision as revision
from manual_apply import apply, undo, undo_plan, main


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
        self.result = result
        self.result_path = self.directory / 'addition.json'
        self.result_path.write_text(json.dumps(result), encoding='utf-8')
        self.argv = ['manual_apply.py', '--group', 'vpn', '--interface', 'WG', '--domain', 'added.example',
                     '--undo', str(self.directory / 'before'), '--result', str(self.result_path)]

    def test_cli_preview_has_no_side_effects(self):
        output = StringIO()
        with patch('sys.argv', self.argv), patch('manual_apply.stable_inventory', return_value=self.current), \
                patch('manual_apply.undo') as write, redirect_stdout(output):
            self.assertEqual(main(), 0)
            write.assert_not_called()
        plan = json.loads(output.getvalue())
        self.assertEqual(plan['rows_used'], 2)
        self.assertEqual(plan['operation'], 'remove')
        self.assertEqual(plan['dns_configuration_revision'], revision(self.current))

    def test_cli_rejects_unsuccessful_results(self):
        args = self.argv + ['--apply', '--expected-revision', revision(self.current),
                            '--backup', str(self.directory / 'backup')]
        for field, value in [('status', 'save_result_unknown'), ('network_changes', False),
                             ('saved_state_verified', False)]:
            self.result_path.write_text(json.dumps(dict(self.result, **{field: value})), encoding='utf-8')
            with self.subTest(field=field), patch('sys.argv', args), patch('manual_apply.undo') as write, \
                    patch('manual_apply.os.geteuid', return_value=0, create=True), redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    main()
                self.assertEqual(exc.exception.code, 1)
                write.assert_not_called()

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
