import copy
from contextlib import nullcontext
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

from inventory_diff import dns_configuration_revision
from manual_apply import apply, main, prepare, proposal, check_proposal, run_with_result_file


def snapshot(entries=None, interface='Wireguard0'):
    return {'network_changes': False, 'groups': [{'name': 'vpn', 'entries': entries or [],
            'excluded_entries': [], 'routes': [{'interface': interface, 'auto': 'yes'}]}]}


class ManualApplyTests(unittest.TestCase):
    def test_browser_decision_before_reserving_files(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            data = snapshot()
            revision = dns_configuration_revision(data)
            argv = ['manual_apply.py', '--apply', '--browser-confirm', '--panel-identity', '42000', '42000',
                    '--result-out', str(root / 'result.json'), '--backup', str(root / 'backup.json'),
                    '--group', 'vpn', '--interface', 'Wireguard0', '--domain', 'site.example',
                    '--expected-revision', revision]
            for decision in ('expired', 'cancel', 'invalid', 'confirm'):
                with patch.object(sys, 'argv', argv), patch('manual_apply.stable_inventory', return_value=data), \
                        patch('manual_apply.os.geteuid', return_value=0, create=True), redirect_stdout(StringIO()), \
                        patch('confirm_change.require_operator') as gate, patch('confirm_change.prompt', return_value=decision) as prompt, \
                        patch('manual_apply.apply', return_value={'status': 'saved_dns_fields_match'}) as apply_mock:
                    self.assertEqual(main(), 0 if decision == 'confirm' else 2)
                    gate.assert_called_once_with([42000, 42000])
                    self.assertEqual(prompt.call_args.args[0]['operation'], 'add')
                    self.assertEqual(prompt.call_args.args[0]['revision'], revision)
                    self.assertEqual(apply_mock.call_count, int(decision == 'confirm'))
                    self.assertEqual(len(list(root.iterdir())), int(decision == 'confirm'))

    def test_browser_requires_unprivileged_panel_identity(self):
        for flags in (['--browser-confirm', '--apply'], ['--panel-identity', '12', '13']):
            with patch.object(sys, 'argv', ['manual_apply.py', *flags]), redirect_stderr(StringIO()), \
                    patch('manual_apply.stable_inventory') as read, self.assertRaises(SystemExit) as exc:
                main()
            self.assertEqual(exc.exception.code, 2)
            read.assert_not_called()

    def test_expired_after_backup_prevents_write(self):
        before = snapshot()
        with tempfile.TemporaryDirectory() as work, patch(
                'manual_apply.check_controls', side_effect=['a' * 64, ValueError('expired')]) as verify:
            backup = Path(work) / 'before.json'
            with self.assertRaisesRegex(ValueError, 'expired'):
                apply('vpn', 'Wireguard0', 'target.example', dns_configuration_revision(before), backup,
                      read=lambda **_: before, command=self.fail, lock=nullcontext,
                      controls=('paired.json', 'home', 'wan', 'vpn'), expected_series='a' * 64)
            self.assertEqual(verify.call_count, 2)
            self.assertTrue(backup.is_file())

    def test_strict_flags_cannot_be_partially_applied(self):
        for flags in (['--expected-series-sha256', 'a' * 64],
                      ['--require-controls', 'paired.json', 'home', 'wan', 'vpn', '--apply'],
                      ['--require-controls', 'paired.json', 'home', 'wan', 'vpn', '--undo', 'old']):
            with patch.object(sys, 'argv', ['manual_apply.py', *flags]), redirect_stderr(StringIO()), \
                    patch('manual_apply.stable_inventory') as read, self.assertRaises(SystemExit) as exc:
                main()
            self.assertEqual(exc.exception.code, 2)
            read.assert_not_called()

    def test_result_file_is_reserved_and_verified(self):
        outcome = {'status': 'observed_after_command_error', 'network_changes': True}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt'
            def operation():
                self.assertTrue(path.exists())
                return outcome
            self.assertEqual(run_with_result_file(path, operation), (outcome, True))
            self.assertEqual(json.loads(path.read_text(encoding='utf-8')), outcome)
            with self.assertRaises(FileExistsError):
                run_with_result_file(path, self.fail)
            with patch('manual_apply.os.fsync', side_effect=OSError('full')):
                self.assertEqual(run_with_result_file(Path(directory) / 'new', lambda: outcome), (outcome, False))

    def test_backup_io_failure_never_changes_dns(self):
        before = snapshot()
        for failure in (patch('private_file.os.fsync', side_effect=OSError('full')),
                        patch('manual_apply.load_snapshot', return_value=snapshot(['other.example']))):
            with failure, tempfile.TemporaryDirectory() as directory, self.assertRaises((ValueError, OSError)):
                apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before),
                      Path(directory) / 'backup', read=lambda **_: before, command=self.fail, lock=nullcontext)

    def test_cli_preserves_receipt_on_output_failure(self):
        result = {'status': 'saved_dns_fields_match', 'receipt': {'kind': 'manual-add-v1'}}
        with tempfile.TemporaryDirectory() as directory:
            args = ['manual_apply.py', '--group', 'vpn', '--interface', 'WG', '--domain', 'new.example',
                    '--apply', '--expected-revision', 'a' * 64, '--backup', str(Path(directory) / 'before'),
                    '--result-out', str(Path(directory) / 'result')]
            output = StringIO()
            with patch.object(sys, 'argv', args), patch('manual_apply.apply', return_value=result) as write, \
                    patch('manual_apply.os.geteuid', return_value=0, create=True), \
                    patch('manual_apply.os.fsync', side_effect=OSError('full')), \
                    redirect_stderr(StringIO()), redirect_stdout(output), self.assertRaises(SystemExit) as exc:
                main()
            self.assertEqual(exc.exception.code, 3)
            write.assert_called_once()
            self.assertEqual(json.loads(output.getvalue()), result)

    def test_proposal_cli_only_reads_current_dns(self):
        inventory = snapshot(['private.example'])
        data = proposal(prepare(inventory, 'vpn', 'Wireguard0', 'new.example'))
        self.assertNotIn('private.example', json.dumps(data))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'proposal.json'
            path.write_text(json.dumps(data), encoding='utf-8')
            argv = ['manual_apply.py', '--proposal', str(path)]
            output = StringIO()
            with patch.object(sys, 'argv', argv), patch('manual_apply.apply') as write, \
                    patch('manual_apply.stable_inventory', return_value=inventory) as read, redirect_stdout(output):
                self.assertEqual(main(), 0)
                read.assert_called_once_with(source='rc')
                write.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())['domain'], 'new.example')
            for extra in (['--apply'], ['--domain', 'other.example'], ['--undo', 'old']):
                with patch.object(sys, 'argv', argv + extra), patch('manual_apply.stable_inventory') as read, \
                        redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                    main()
                read.assert_not_called()
            path.write_text('{"domain":"example.com","domain":"other.example"}', encoding='utf-8')
            with patch.object(sys, 'argv', argv), patch('manual_apply.stable_inventory') as read, \
                    redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                main()
            read.assert_not_called()

    def test_proposal_refuses_changes_and_unexpected_fields(self):
        data = proposal(prepare(snapshot(), 'vpn', 'Wireguard0', 'new.example'))
        for invalid in (dict(data, domain='blocked.ru'), dict(data, command='save'),
                        dict(data, automatically_approved=0), dict(data, kind='other')):
            with self.assertRaises(ValueError):
                check_proposal(snapshot(), invalid)
        with self.assertRaises(ValueError):
            check_proposal(snapshot(['more.example']), data)

    def test_cli_preview_reads_only_and_apply_needs_explicit_inputs(self):
        args = ['manual_apply.py', '--group', 'vpn', '--interface', 'Wireguard0', '--domain', 'new.example']
        output = StringIO()
        with patch.object(sys, 'argv', args), patch('manual_apply.stable_inventory', return_value=snapshot()) as read, \
                patch('manual_apply.apply') as write, redirect_stdout(output):
            self.assertEqual(main(), 0)
        self.assertFalse(json.loads(output.getvalue())['network_changes'])
        read.assert_called_once_with(source='rc')
        write.assert_not_called()
        with patch.object(sys, 'argv', args + ['--apply']), patch('manual_apply.apply') as write, \
                redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            main()
        write.assert_not_called()

    def test_explicit_addition_checks_current_and_saved_lists(self):
        before, after = snapshot(['old.example']), snapshot(['old.example', 'new.example'])
        states = iter([before, before, copy.deepcopy(before), after, before, after, copy.deepcopy(after), copy.deepcopy(after)])
        calls = []
        def read(*, source):
            calls.append(('read', source))
            return next(states)
        def command(value):
            calls.append(('command', value))
            return True
        with tempfile.TemporaryDirectory() as directory:
            backup = Path(directory) / 'before.json'
            result = apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), backup,
                           read=read, command=command, lock=nullcontext)
            self.assertEqual(json.loads(backup.read_text(encoding='utf-8')), before)
        self.assertEqual(result['status'], 'saved_dns_fields_match')
        self.assertFalse(result['actual_route_verified'])
        self.assertEqual([item[1] for item in calls if item[0] == 'command'],
                         ['object-group fqdn vpn include new.example', 'system configuration save'])

    def test_changed_configuration_aborts_before_mutation(self):
        before, changed = snapshot(['old.example']), snapshot(['changed.example'])
        states = iter([before, before, changed])
        commands = []
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
            apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), Path(directory) / 'backup',
                  read=lambda **_: next(states), command=lambda value: commands.append(value), lock=nullcontext)
        self.assertEqual(commands, [])

    def test_stale_preview_does_not_create_backup_or_issue_commands(self):
        before, current = snapshot(['old.example']), snapshot(['other.example'])
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            backup = Path(directory) / 'backup'
            with self.assertRaises(ValueError):
                apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), backup,
                      read=lambda **_: current, command=lambda value: commands.append(value), lock=nullcontext)
            self.assertFalse(backup.exists())
        self.assertEqual(commands, [])

    def test_command_error_never_saves_or_retries(self):
        before, after = snapshot(), snapshot(['new.example'])
        states = iter([before, before, before, after])
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            result = apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), Path(directory) / 'backup',
                           read=lambda **_: next(states), command=lambda value: commands.append(value) or False, lock=nullcontext)
        self.assertEqual(result['status'], 'observed_after_command_error')
        self.assertEqual(len(commands), 1)

    def test_unexpected_post_change_never_saves_or_rolls_back(self):
        before, after = snapshot(), snapshot(['new.example', 'someone-else.example'])
        states = iter([before, before, before, after])
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            result = apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), Path(directory) / 'backup',
                           read=lambda **_: next(states), command=lambda value: commands.append(value) or True, lock=nullcontext)
        self.assertEqual(result['status'], 'unexpected_or_missing_change')
        self.assertEqual(len(commands), 1)

    def test_read_failure_after_mutation_reports_unknown_without_retry(self):
        before = snapshot()
        calls = []
        def read(*, source):
            calls.append(source)
            if len(calls) == 4:
                raise OSError('unavailable')
            return before
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            result = apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), Path(directory) / 'backup',
                           read=read, command=lambda value: commands.append(value) or True, lock=nullcontext)
        self.assertEqual(result['status'], 'write_result_unknown')
        self.assertIsNone(result['network_changes'])
        self.assertEqual(len(commands), 1)

    def test_unverified_saved_configuration_is_not_called_success(self):
        before, after = snapshot(), snapshot(['new.example'])
        states = iter([before, before, before, after, before, after, before, after])
        with tempfile.TemporaryDirectory() as directory:
            result = apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), Path(directory) / 'backup',
                           read=lambda **_: next(states), command=lambda _: True, lock=nullcontext)
        self.assertEqual(result['status'], 'save_result_unknown')
        self.assertFalse(result['saved_state_verified'])

    def test_invalid_snapshot_after_write_is_unknown_and_never_saved(self):
        before = snapshot()
        states = iter([before, before, before, {'network_changes': False, 'groups': 'invalid'}])
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            result = apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), Path(directory) / 'backup',
                           read=lambda **_: next(states), command=lambda value: commands.append(value) or True, lock=nullcontext)
        self.assertEqual(result['status'], 'write_result_unknown')
        self.assertEqual(len(commands), 1)

    def test_existing_domain_and_excluded_domains_never_write(self):
        before = snapshot(['old.example'])
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            backup = Path(directory) / 'backup'
            result = apply('vpn', 'Wireguard0', 'old.example', dns_configuration_revision(before), backup,
                           read=lambda **_: before, command=lambda value: commands.append(value), lock=nullcontext)
            self.assertEqual(result['status'], 'already_present')
            self.assertFalse(backup.exists())
        self.assertEqual(commands, [])
        for name in ('example.ru', 'bad name', 'hidden.onion'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                prepare(before, 'vpn', 'Wireguard0', name)

    def test_overlap_across_groups_and_exclusions(self):
        for field in ('entries', 'excluded_entries'):
            data = snapshot()
            other = snapshot()['groups'][0]
            other['name'] = 'other'
            other[field] = ['sub.example.org']
            data['groups'].append(other)
            for name in ('example.org', 'sub.example.org', 'a.sub.example.org'):
                with self.subTest(field=field, name=name), self.assertRaises(ValueError):
                    prepare(data, 'vpn', 'Wireguard0', name)
            prepare(data, 'vpn', 'Wireguard0', 'othersub.example.org')

    def test_exclusions_count_towards_capacity(self):
        data = snapshot()
        data['groups'][0]['excluded_entries'] = [str(i) + '.example' for i in range(300)]
        with self.assertRaises(ValueError):
            prepare(data, 'vpn', 'Wireguard0', 'new.example')

    def test_unsaved_dns_edits_block_write_before_backup(self):
        before = snapshot()
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            backup = Path(directory) / 'backup'
            with self.assertRaisesRegex(ValueError, 'unsaved'):
                apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), backup,
                      read=lambda source: before if source == 'rc' else snapshot(['different.example']),
                      command=commands.append, lock=nullcontext)
            self.assertFalse(backup.exists())
            self.assertEqual(commands, [])

    def test_pre_save_conflict_or_read_failure_stops_after_include(self):
        before, after = snapshot(), snapshot(['new.example'])
        changed = snapshot(['different.example'])
        for saved, running, status in ((changed, after, 'conflict_before_save'),
                                       (before, changed, 'conflict_before_save'),
                                       (None, after, 'pre_save_check_failed')):
            states = iter([before, before, before, after, saved, running])
            commands = []
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                result = apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before),
                               Path(directory) / 'backup', read=lambda **_: next(states),
                               command=lambda value: commands.append(value) or True, lock=nullcontext)
                self.assertEqual(result['status'], status)
                self.assertFalse(result['saved_state_verified'])
                self.assertEqual(commands, ['object-group fqdn vpn include new.example'])

    def test_existing_backup_cannot_be_overwritten_or_trigger_write(self):
        before = snapshot()
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            backup = Path(directory) / 'backup.json'
            backup.write_text('existing', encoding='utf-8')
            with self.assertRaises(FileExistsError):
                apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(before), backup,
                      read=lambda **_: before, command=lambda value: calls.append(value), lock=nullcontext)
            self.assertEqual(backup.read_text(encoding='utf-8'), 'existing')
        self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()


class ReviewedActionTests(unittest.TestCase):
    def test_multiple_routes_abort_before_backup(self):
        data = snapshot()
        data['groups'][0]['routes'].append({'interface': 'Wireguard1'})
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaisesRegex(ValueError, 'ambiguous'):
                apply('vpn', 'Wireguard0', 'new.example', dns_configuration_revision(data),
                      Path(work) / 'backup', read=lambda **_: data, command=self.fail, lock=nullcontext)
            self.assertEqual(list(Path(work).iterdir()), [])

    def test_cli_matches_separately_reviewed_proposal(self):
        from manual_apply import proposal_digest
        data = snapshot()
        original = proposal(prepare(data, 'vpn', 'Wireguard0', 'new.example'))
        digest = proposal_digest(original)
        self.assertEqual(digest, proposal_digest(dict(reversed(list(original.items())))))
        with tempfile.TemporaryDirectory() as work, patch('manual_apply.stable_inventory', return_value=data), \
                patch('manual_apply.os.geteuid', return_value=0, create=True), patch('manual_apply.apply') as write, \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            argv = ['manual_apply.py', '--apply', '--interface', 'Wireguard0', '--group', 'vpn',
                    '--backup', str(Path(work) / 'backup'), '--result-out', str(Path(work) / 'result'),
                    '--expected-revision', original['revision'], '--expected-proposal-sha256', digest, '--domain']
            with patch.object(sys, 'argv', argv + ['other.example']), self.assertRaises(SystemExit):
                main()
            write.assert_not_called()
            self.assertEqual(list(Path(work).iterdir()), [])
            paired = Path(work) / 'paired.json'
            paired.write_bytes(b'private-changed-data')
            strict = argv + ['new.example', '--require-controls', str(paired), 'home', 'wan', 'vpn',
                             '--expected-series-sha256', '0' * 64]
            with patch.object(sys, 'argv', strict), redirect_stderr(StringIO()) as err, self.assertRaises(SystemExit):
                main()
            self.assertIn('Paired file differs', err.getvalue())
            self.assertNotIn('private-changed-data', err.getvalue())
            self.assertEqual(list(Path(work).iterdir()), [paired])
            write.assert_not_called()
            write.return_value = {'status': 'saved_dns_fields_match'}
            with patch.object(sys, 'argv', argv + ['new.example']):
                self.assertEqual(main(), 0)
            write.assert_called_once()
