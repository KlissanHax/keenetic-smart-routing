import os
import json
from datetime import datetime, timedelta, timezone
import subprocess
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from inventory_diff import dns_configuration_revision
from manual_apply import apply
from save_guard import SaveGuard, compare, ConfigurationUnavailable, PendingChanges, _signature


def config(present=False, extra=b'', agent=b'cli'):
    return (b'! $$$ Agent: ' + agent + b'\n! $$$ Last change: test\n! $$$ Md5 checksum: test\n!\n'
            b'object-group fqdn vpn\n    include old.example\n' +
            (b'    include new.example\n' if present else b'') +
            b'!\ndns-proxy\n' + extra + b'!\n')


class SaveGuardTests(unittest.TestCase):
    def test_section_summary_omits_raw_data_and_fingerprints(self):
        from save_guard import report
        from dashboard import configuration_status
        baseline = config()
        for contents, categories in ((config(extra=b'    https private.example\n'), ['dns']),
                                     (config(True), ['lists']),
                                     (config(extra=b'interface Other\n'), ['other']),
                                     (baseline, [])):
            with patch('save_guard._read', side_effect=[contents, baseline]*2):
                result = report()
            self.assertEqual(result['sections'], categories)
            self.assertNotIn('example', json.dumps(result))
            self.assertEqual(set(result), {'version','configuration','sections','created_at','network_changes'})
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/'status.json'
            path.write_text(json.dumps(result))
            self.assertIn('совпали', configuration_status(path, now))
            self.assertNotIn('совпали', configuration_status(path, now + timedelta(minutes=16)))
            for change in (dict(network_changes=True), dict(sections=['dns']), dict(version=True),
                           dict(extra='sensitive'), dict(created_at=None), dict(configuration='<script>')):
                path.write_text(json.dumps(dict(result, **change)))
                page = configuration_status(path, now)
                self.assertIn('Не удалось проверить отчёт', page)
                self.assertNotIn('<script>', page)

    def test_comparison_ignores_only_metadata(self):
        baseline = config()
        alt = config(agent=b'other').replace(b'\n', b'\r\n') + b'\x1b[K'
        extra = config(extra=b'    https https://example.com/dns-query\n')
        for values, expected in (([baseline, alt] * 2, 'match'),
                                 ([extra, baseline] * 2, 'different'),
                                 ([baseline, baseline, extra, baseline], 'unstable')):
            with patch('save_guard._read', side_effect=values):
                self.assertEqual(compare(), expected)

    def test_invalid_or_incomplete_cannot_match(self):
        for raw in (b'', b'OK\n', config()[:-2], config().replace(b'!', b'?'),
                    config(extra=b'\x00'), config(extra=b'\x1b[10m')):
            with patch('save_guard._read', return_value=raw):
                self.assertEqual(compare(), 'unavailable')
        with patch('save_guard._read', side_effect=OSError('private content')):
            self.assertEqual(compare(), 'unavailable')

    def test_only_exact_target_group_is_ignored(self):
        target = ('vpn', 'new.example')
        digest, present = _signature(config(), target)
        self.assertFalse(present)
        self.assertEqual(_signature(config(True), target), (digest, True))
        other = config(extra=b'!\nobject-group fqdn other\n    include new.example\n')
        self.assertNotEqual(_signature(other, target)[0], digest)
        for raw in (config(extra=b'object-group fqdn vpn\n'),
                    config().replace(b'vpn', b'vpn2'),
                    config(True).replace(b'    include new.example\n', b'    include new.example\n'*2)):
            with self.assertRaises(ConfigurationUnavailable):
                _signature(raw, target)

    def test_removal_checks_exact_delta_and_boot_copy(self):
        with patch('save_guard._read', side_effect=[config(True)] * 3 +
                   [config(True), config(), config(), config()]):
            guard = SaveGuard('object-group fqdn vpn no include new.example')
            self.assertTrue(guard.matches(True, False))
            self.assertTrue(guard.matches(True, True))

    def exercise(self, folder, backend, reads):
        def snapshot(present):
            entries = ['old.example'] + (['new.example'] if present else [])
            return dict(network_changes=False, groups=[dict(name='vpn', entries=entries,
                        excluded_entries=[], routes=[dict(interface='wg')])])
        states = iter([False, False, False, True, False, True, True, True])
        with patch('manual_apply.ndmc', backend), patch('save_guard._read', side_effect=reads):
            return apply('vpn', 'wg', 'new.example', dns_configuration_revision(snapshot(False)),
                         Path(folder) / 'backup.json', read=lambda **kw: snapshot(next(states)),
                         command=backend, lock=nullcontext)

    def test_dns_snapshot_alone_cannot_authorize_saving_other_edits(self):
        for reads in ([config(), config(), config(extra=b'    changed\n')],
                      [config()] * 4 + [config(extra=b'    changed\n')]):
            calls = []
            with tempfile.TemporaryDirectory() as folder, self.assertRaises(PendingChanges):
                self.exercise(folder, calls.append, reads)
            self.assertFalse(calls)

    def test_changes_during_mutation_or_unpersisted_save_never_issue_receipt(self):
        for status, tail, count in (
                ('conflict_before_save', [config(), config(True, b'    changed\n')], 1),
                ('pre_save_check_failed', [OSError('unavailable')], 1),
                ('save_result_unknown', [config(), config(True), config()], 2),
                ('saved_dns_fields_match', [config(), config(True), config(True), config(True)], 2)):
            calls = []
            def command(value):
                calls.append(value)
                return True
            with tempfile.TemporaryDirectory() as folder:
                result = self.exercise(folder, command, [config()] * 5 + tail)
            self.assertEqual(result['status'], status)
            self.assertEqual(len(calls), count)
            self.assertEqual('receipt' in result, status == 'saved_dns_fields_match')

    @unittest.skipUnless(os.name == 'posix', 'requires file descriptor polling')
    def test_bounded_reader(self):
        import sys
        from save_guard import _read
        spawn = subprocess.Popen
        def launch(argv, **kwargs):
            self.assertEqual(argv, ['/bin/ndmc', '-c', 'more startup-config'])
            return spawn([sys.executable, '-c', 'print("x"*10000)'], **kwargs)
        with patch('save_guard.subprocess.Popen', side_effect=launch):
            self.assertEqual(len(_read(True)), 10001)
            with patch('save_guard.LIMIT', 5000), self.assertRaises(ConfigurationUnavailable):
                _read(True)
