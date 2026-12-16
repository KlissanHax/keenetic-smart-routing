import json
import sys
from io import StringIO
import tempfile
import unittest
from copy import deepcopy
from contextlib import nullcontext, redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cleanup_review import check_files, render
from manual_apply import undo, main
from inventory_diff import dns_configuration_revision, snapshot_fingerprint
from maintenance_scan import prepare, run, save_report


class CleanupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.files = SimpleNamespace(inventory_full_path=root / 'current', inventory_before_path=root / 'before',
                                     confirmation_path=root / 'series', maintenance_report_path=root / 'batch',
                                     addition_result_path=root / 'receipt',
                                     cleanup_review=[root / 'notes', 'home', 'wan', 'vpn'])
        self.now = datetime(2026, 12, 16, 10, tzinfo=timezone.utc)
        self.name = 'news.example'
        before = dict(created_at=self.now.isoformat(), network_changes=False,
                      source_commands=['show rc object-group fqdn', 'show rc dns-proxy route'],
                      groups=[dict(name='scanner', entries=[], excluded_entries=[], routes=[dict(interface='vpn')])])
        self.advance(10)
        current = deepcopy(before)
        current['created_at'] = self.now.isoformat()
        current['groups'][0]['entries'].append(self.name)
        self.files.inventory_full_path.write_text(json.dumps(current))
        self.files.inventory_before_path.write_text(json.dumps(before))
        self.fingerprint = snapshot_fingerprint(current)
        self.receipt = dict(kind='manual-add-v1', group='scanner', interface='vpn', domain=self.name,
                            before=dns_configuration_revision(before), after=dns_configuration_revision(current))
        with patch('maintenance_scan.validate_interfaces'):
            batch = run(prepare(current, 'scanner'), 'wan', 'vpn', probe=self.sample,
                        sleep=self.advance, clock=lambda: self.now.timestamp(), utcnow=lambda: self.now)
        digest = save_report(self.files.maintenance_report_path, batch)
        self.advance(10)
        self.notes = dict(kind='audit-notes-v1', created_at=self.now.isoformat(), group='scanner',
                          snapshot=self.fingerprint, report_sha256=digest, network_changes=False,
                          automatic_removal_allowed=False,
                          choices=[dict(domain=self.name, decision='review_for_removal')])
        self.series = dict(purpose='recovery', context_label='home', network_changes=False,
                           automatically_approved=False, error_type=None, comparisons=[])
        control = deepcopy(self.series)
        self.series['control_series'] = control
        for _ in range(3):
            self.advance(300)
            self.series['comparisons'].append(self.sample(self.name))
            self.advance(2)
            control['comparisons'].append(self.sample('control.test'))

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)

    def sample(self, name, *args, **kwargs):
        return dict(domain=name, started_at=self.now.isoformat(), automatic_route_change=False,
                    egress_distinct=True, target_address='8.8.8.8' if name == self.name else '1.1.1.1',
                    observations=[dict(interface=i, egress_stable=True, attempts=[dict(http_status=200)])
                                  for i in ('wan', 'vpn')])

    def page(self):
        self.files.confirmation_path.write_text(json.dumps(self.series))
        self.files.cleanup_review[0].write_text(json.dumps(self.notes))
        self.files.addition_result_path.write_text(json.dumps(dict(receipt=self.receipt, network_changes=True,
            actual_route_verified=False, saved_state_verified=True, status='saved_dns_fields_match')))
        with patch('socket.socket', side_effect=AssertionError), patch('subprocess.Popen', side_effect=AssertionError):
            return render(self.files, self.fingerprint, self.now)

    def test_exact_agreement_is_advisory_only(self):
        page = self.page()
        self.assertIn('Файлы согласуются', page)
        self.assertIn((self.now + timedelta(seconds=598)).strftime('%d.%m.%Y %H:%M:%S UTC'), page)
        self.assertIn('три раунда с контрольным сайтом', page)
        self.assertIn('Список не изменён', page)
        self.assertNotIn('<form', page)

    def test_earliest_expiring_evidence_sets_deadline(self):
        self.advance(2600)
        for part in (self.series, self.series['control_series']):
            sample = part['comparisons'][-1]
            sample['started_at'] = (datetime.fromisoformat(sample['started_at']) + timedelta(seconds=2600)).isoformat()
        deadline = datetime.fromisoformat(self.series['comparisons'][0]['started_at']) + timedelta(hours=1)
        self.assertIn(deadline.strftime('%d.%m.%Y %H:%M:%S UTC'), self.page())
        self.advance(400)
        self.assertNotIn('Файлы согласуются', self.page())

    def test_protection_index_preserves_label_boundaries(self):
        from domain_policy import ProtectedDomains, protected_scope
        guards = ProtectedDomains(f'login.site{i}.example' for i in range(1000))
        for i in (0, 1, 21, 100, 999, 1000):
            for prefix in ('', 'login.', 'v2.login.', 'notlogin.', 'cdn.', 'alt-'):
                name = f'{prefix}site{i}.example'
                expected = any(name == g or name.endswith('.' + g) or g.endswith('.' + name)
                               for g in guards)
                self.assertEqual(protected_scope(name, guards), expected, name)

    def test_protected_scope_is_pinned_and_checks_both_directions(self):
        from domain_policy import protected_scope
        policy = self.files.inventory_full_path.with_name('protected')
        self.files.protect_file = policy
        policy.write_text('# example\nNEWS.EXAMPLE.\n',encoding='utf-8-sig')
        self.assertIn('Личная защита', self.page())
        original, options = self.inputs()
        policy.write_text('account.news.example')
        with self.assertRaises(ValueError):
            check_files(original,self.receipt,options,now=self.now,protect_file=policy)
        policy.write_text('notnews.example')
        digest = check_files(original,self.receipt,options,now=self.now,protect_file=policy)
        self.assertIn(digest,self.page())
        self.assertTrue(protected_scope('x.news.example',{'news.example'}))
        self.assertFalse(protected_scope('notnews.example',{'news.example'}))
        for value in ('', '# comment', 'bad name', 'different.example'):
            policy.write_text(value)
            with self.assertRaises(ValueError):
                check_files(original,self.receipt,options,digest,now=self.now,protect_file=policy)
        with self.assertRaises(ValueError):
            check_files(original,self.receipt,options,digest,now=self.now)

    def test_keep_or_retry_never_suggests_removal(self):
        for choice in ('keep', 'recheck'):
            self.notes['choices'][0]['decision'] = choice
            self.assertIn('не отмечен', self.page())

    def test_unrelated_or_older_confirmation(self):
        self.notes['created_at'] = self.now.isoformat()
        self.assertIn('нужна новая проверка', self.page())
        self.files.cleanup_review[1] = 'office'
        self.assertIn('Сверьте домен', self.page())

    def test_protected_service_stays_in_the_list(self):
        self.receipt['domain'] = 'video.googlevideo.com'
        page = self.page()
        self.assertIn('Оставьте запись в VPN',page)
        self.assertIn('переключение видео',page)

    def test_modified_receipt(self):
        self.receipt['domain'] = 'another.example'
        self.assertIn('Оставьте запись', self.page())

    def test_explicit_route_alias_does_not_override_probe_pair(self):
        import hashlib
        batch = json.loads(self.files.maintenance_report_path.read_text())
        batch['interfaces'][1] = 'nwg0'
        for data in (batch['results'][0], self.series, self.series['control_series']):
            for item in data['comparisons']:
                item['observations'][1]['interface'] = 'nwg0'
        raw = json.dumps(batch).encode()
        self.files.maintenance_report_path.write_bytes(raw)
        self.notes['report_sha256'] = hashlib.sha256(raw).hexdigest()
        self.files.cleanup_review[3] = 'nwg0'
        self.assertIn('Оставьте запись', self.page())
        self.files.cleanup_review.append('vpn')
        self.assertIn('Файлы согласуются', self.page())
        self.files.cleanup_review[3] = 'nwg1'
        self.assertIn('Оставьте запись', self.page())
        self.files.cleanup_review[3:] = ['nwg0', 'wrong']
        self.assertIn('Оставьте запись', self.page())

    def test_control_failure_even_with_success_label(self):
        self.series['control_review'] = dict(state='recovery_manual_review')
        self.series['control_series']['comparisons'][1]['observations'][1]['attempts'][0]['http_status'] = 503
        self.assertIn('Оставьте запись', self.page())

    def test_stale(self):
        self.advance(3601)
        self.assertIn('Оставьте запись', self.page())

    def test_digest_matches_dashboard_and_expires(self):
        page = self.page()
        original, options = self.inputs()
        digest = check_files(original, self.receipt, options, now=self.now)
        self.assertIn(digest, page)
        self.advance(601)
        with self.assertRaises(ValueError):
            check_files(original, self.receipt, options, digest, now=self.now)

    def test_preview_cli_and_dashboard_agree(self):
        page = self.page()
        _, options = self.inputs()
        current = json.loads(self.files.inventory_full_path.read_text())
        argv = ['manual_apply.py', '--group', 'scanner', '--interface', 'vpn', '--domain', self.name,
                '--undo', str(self.files.inventory_before_path), '--result', str(self.files.addition_result_path),
                '--require-cleanup', *map(str, options)]
        stream = StringIO()
        with patch.object(sys, 'argv', argv), patch('cleanup_review.datetime') as dt, redirect_stdout(stream), \
                patch('manual_apply.stable_inventory', return_value=current), patch('manual_apply.undo') as operation:
            dt.now.return_value = self.now
            self.assertEqual(main(), 0)
            operation.assert_not_called()
        self.assertIn(json.loads(stream.getvalue())['cleanup_sha256'], page)
        with patch.object(sys, 'argv', argv + ['--apply']), redirect_stderr(StringIO()), \
                patch('manual_apply.stable_inventory') as read, self.assertRaises(SystemExit) as exc:
            main()
        self.assertEqual(exc.exception.code, 2)
        read.assert_not_called()

    def inputs(self):
        saved = self.files
        original = json.loads(saved.inventory_before_path.read_text())
        notes, context, direct, vpn = saved.cleanup_review
        return original, [saved.inventory_full_path, notes, saved.maintenance_report_path,
                          saved.confirmation_path, context, direct, vpn]

    def test_second_check_prevents_change_after_backup(self):
        self.page()
        original, options = self.inputs()
        digest = check_files(original, self.receipt, options, now=self.now)
        current = json.loads(self.files.inventory_full_path.read_text())
        backup = self.root_path('backup')
        sent = []
        def read(source):
            if source == 'sc':
                self.notes['choices'][0]['decision'] = 'keep'
                options[1].write_text(json.dumps(self.notes))
            return current
        with patch('cleanup_review.datetime') as dt, self.assertRaises(ValueError):
            dt.now.return_value = self.now
            undo(original, self.receipt, 'scanner', 'vpn', self.name, self.receipt['after'], backup,
                 read=read, lock=nullcontext, command=sent.append, cleanup=options, expected_cleanup=digest)
        self.assertEqual(sent, [])
        self.assertTrue(backup.exists())

    def root_path(self, name):
        return self.files.inventory_full_path.parent / name

    def test_successful_undo_only_in_simulation(self):
        self.page()
        original, options = self.inputs()
        digest = check_files(original, self.receipt, options, now=self.now)
        current = json.loads(self.files.inventory_full_path.read_text())
        sent = []
        def read(source):
            return original if len(sent) >= (1 if source == 'rc' else 2) else current
        def simulate(command):
            sent.append(command)
            return True
        with patch('cleanup_review.datetime') as dt:
            dt.now.return_value = self.now
            result = undo(original, self.receipt, 'scanner', 'vpn', self.name, self.receipt['after'],
                          self.root_path('backup'), read=read, lock=nullcontext, command=simulate,
                          cleanup=options, expected_cleanup=digest)
        self.assertEqual(sent, ['object-group fqdn scanner no include news.example', 'system configuration save'])
        self.assertEqual(result['status'], 'saved_dns_fields_match')
