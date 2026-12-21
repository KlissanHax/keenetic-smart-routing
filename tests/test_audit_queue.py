from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from audit_queue import execute
from audit_schedule import Schedule, exclusive_run
from maintenance_scan import run


class QueueTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.root.chmod(0o700)
        self.source = self.root / 'snapshot.json'
        self.time = datetime(2026, 12, 4, 3, tzinfo=timezone.utc)
        self.groups = ['first', 'second']
        self.snapshot = dict(created_at=self.time.isoformat(), network_changes=False,
                             groups=[dict(name=k, entries=[k + '.example.com', 'skip.ru'],
                                          routes=[], excluded_entries=[]) for k in self.groups])
        self.save()
        self.calls = []
        self.elapsed = 0
        self.schedule = Schedule('daily')
        for module in ('maintenance_scan', 'audit_queue'):
            mock = patch(module + '.validate_interfaces')
            mock.start()
            self.addCleanup(mock.stop)

    def test_calendar_cli_preview_matches_arguments(self):
        import subprocess
        import sys
        from dashboard import schedule_preview
        path = self.root / 'schedule.json'
        path.write_text(schedule_preview('frequency=daily', self.now(), download=True))
        command = [sys.executable, '-B', str(Path(__file__).resolve().parents[1] / 'audit_queue.py'),
                   str(self.source), str(self.root), 'wan', 'vpn', *self.groups, '--schedule-file', str(path)]
        preview = subprocess.run(command, capture_output=True, timeout=15, check=True)
        self.assertEqual(json.loads(preview.stdout)['digest'], self.job()['digest'])
        for extra in (['--at', '12:00'], ['--now'], ['--frequency', 'weekly']):
            self.assertEqual(subprocess.run(command + extra, capture_output=True, timeout=15).returncode, 2)
        self.assertFalse((self.root / 'queue-status.json').exists())

    def test_tampered_calendar_cannot_run(self):
        from audit_queue import load_calendar
        from dashboard import schedule_preview
        path = self.root / 'schedule.json'
        digest = self.job()['digest']
        for mode in ('off', 'weekly'):
            path.write_text(schedule_preview('frequency=' + mode, self.now(), download=True))
            self.schedule = load_calendar(path)
            with self.assertRaises(ValueError):
                self.job(digest)
            if mode == 'off':
                with self.assertRaises(ValueError):
                    self.job(self.job()['digest'])
        raw = path.read_text()
        for bad in (raw.replace('1,', 'true,', 1), raw.replace('"at":', '"at":"01:00","at":'),
                    raw.replace('"schedule":', '"run":true,"schedule":'), '[]', raw + ' '*2048):
            path.write_text(bad)
            with self.assertRaises((ValueError, OSError)):
                load_calendar(path)
        self.assertFalse(self.calls)

    def save(self):
        self.source.write_text(json.dumps(self.snapshot))

    def now(self):
        return self.time + timedelta(seconds=self.elapsed)

    def probe(self, name, first, second, **kwargs):
        self.calls.append(name)
        return dict(domain=name, started_at=self.now().isoformat(), target_address='8.8.8.8',
                    automatic_route_change=False, egress_distinct=True,
                    observations=[dict(interface=i, egress_stable=True, attempts=[dict(http_status=200)])
                                  for i in [first, second]])

    def worker(self, plan, first, second, **kwargs):
        def sleep(seconds):
            self.elapsed += seconds
        kwargs.pop('progress')
        return run(plan, first, second, probe=self.probe, clock=lambda: self.elapsed,
                   sleep=sleep, utcnow=self.now, **kwargs)

    def job(self, expected=None, manual=False, worker=None, **options):
        return execute(self.source, self.root, self.groups, 'wan', 'vpn', self.schedule,
                       manual=manual, expected=expected, clock=self.now, worker=worker or self.worker, **options)

    @patch('confirm_change.require_operator')
    @patch('confirm_change.prompt')
    def test_browser_consent_bound_to_manual_plan(self, prompt, require):
        digest = self.job(manual=True)['digest']
        with self.assertRaises(ValueError):
            self.job(self.job()['digest'], browser_confirm=True)
        prompt.assert_not_called()
        for choice in ('expired', 'cancel', 'invalid'):
            prompt.return_value = choice
            result = self.job(digest, manual=True, browser_confirm=True)
            self.assertEqual(result['action'], 'not_confirmed')
            self.assertEqual(list(self.root.iterdir()), [self.source])
            self.assertFalse(self.calls)
        prompt.return_value = 'confirm'
        result = self.job(digest, manual=True, browser_confirm=True, identity=[123, 123])
        require.assert_called_with([123, 123])
        self.assertEqual(prompt.call_args.args[0]['digest'], digest)
        self.assertEqual(result['outcome'], 'reports_complete')

    def test_protection_binding_and_summary(self):
        path = self.root/'protection'
        path.write_text('sub.first.example.com')
        preview = self.job(protect_file=path)
        self.assertEqual(preview['protected_count'],1)
        self.assertNotIn('sub.first.example.com',json.dumps(preview))
        with self.assertRaises(ValueError):
            self.job(preview['digest'])
        self.assertFalse(self.calls)
        result = self.job(preview['digest'],protect_file=path)
        page = (self.root/result['folder']/'report.html').read_text(encoding='utf8')
        self.assertIn('Личная защита.',page)
        self.assertNotIn('sub.first.example.com',page)

    def test_policy_change_during_run_does_not_publish_stale_guidance(self):
        path = self.root/'protection'
        path.write_text('first.example.com')
        preview = self.job(protect_file=path)
        def change(*args,**kwargs):
            path.write_text('second.example.com')
            return self.worker(*args,**kwargs)
        result = self.job(preview['digest'],worker=change,protect_file=path)
        self.assertEqual(result['outcome'],'protection_changed')
        self.assertFalse((self.root/result['folder']/'report.html').exists())
        self.assertTrue((self.root/result['folder']/'progress.json').exists())
        from audit_queue import rebuild_summary
        out = self.root / 'recovered.html'
        args = (self.source, self.root, self.groups, 'wan', 'vpn', result['folder'], out, self.now(), path)
        status = (self.root / 'queue-status.json').read_bytes()
        with patch('audit_queue.dispatch', side_effect=AssertionError), patch('socket.socket', side_effect=AssertionError):
            self.assertEqual(rebuild_summary(*args)['completed_rows'], 2)
            page = out.read_text(encoding='utf8')
            self.assertIn('без новых сетевых запросов', page)
            self.assertIn('Личная защита.', page)
            with self.assertRaises(FileExistsError):
                rebuild_summary(*args)
        self.assertEqual(status, (self.root / 'queue-status.json').read_bytes())

    def test_summary_cli_cannot_start_a_run(self):
        from audit_queue import main
        import io
        result = self.job(self.job()['digest'])
        out = self.root / 'rebuild.html'
        argv = ['audit_queue.py', str(self.source), str(self.root), 'wan', 'vpn', *self.groups,
                '--rebuild-summary', result['folder'], '--out', str(out)]
        with patch('audit_queue.execute', side_effect=AssertionError), patch('sys.stderr', io.StringIO()):
            for extra in (['--run-plan', result['digest']], ['--browser-confirm'], ['--now']):
                with patch('sys.argv', argv + extra), self.assertRaises(SystemExit):
                    main()
            self.assertFalse(out.exists())
            with patch('sys.argv', argv), patch('sys.stdout', io.StringIO()), patch('audit_queue.datetime') as dt:
                dt.now.return_value = self.now()
                self.assertEqual(main(), 0)
        self.assertIn('Личная защита не подключена', out.read_text(encoding='utf8'))

    def test_summary_rebuild_checks_parts_scope_and_folder(self):
        from audit_queue import rebuild_summary
        result = self.job(self.job()['digest'])
        out = self.root / 'new.html'
        def rebuild(folder=result['folder'], first='wan'):
            rebuild_summary(self.source, self.root, self.groups, first, 'vpn', folder, out, self.now())
        with self.assertRaises(ValueError):
            rebuild('../' + result['folder'])
        with self.assertRaises(ValueError):
            rebuild(first='other')
        folder = self.root / result['folder']
        part = folder / 'batch-02.json'
        part.write_bytes(part.read_bytes() + b' ')
        with self.assertRaises(ValueError):
            rebuild()
        part.unlink()
        marker = folder / 'progress.json'
        progress = json.loads(marker.read_text())
        progress['parts'].pop()
        marker.write_text(json.dumps(progress))
        with self.assertRaisesRegex(ValueError, 'complete queue'):
            rebuild()
        self.assertFalse(out.exists())

    def test_whole_report_rebuild_binds_to_run_parts_and_policy(self):
        import hashlib
        from audit_queue import published_summary
        from dashboard import queue_status
        policy = self.root / 'policy'
        policy.write_text('login.first.example.com')
        result = self.job(self.job(protect_file=policy)['digest'], protect_file=policy)
        path = self.root / 'queue-status.json'
        folder = self.root / result['folder']
        (folder/'report.html').write_text('<script>untrusted</script>')
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        def download():
            return published_summary(self.source, path, self.now(), expected=digest, protect_file=policy)
        label = '/queue-report/' + digest
        fp = result['job']['snapshot']
        self.assertNotIn(label, queue_status(path, fp, self.now()))
        self.assertIn(label, queue_status(path, fp, self.now(), allow_summary=True))
        # A summary from a different scope cannot be relabelled by editing only the status.
        original = path.read_bytes()
        try:
            for new_scope in ('a' * 64, None):
                record = json.loads(original)
                if new_scope is None:
                    del record['scope']
                else:
                    record['scope'] = new_scope
                path.write_bytes(json.dumps(record).encode())
                revised = hashlib.sha256(path.read_bytes()).hexdigest()
                with self.assertRaises(ValueError):
                    published_summary(self.source, path, self.now(), expected=revised, protect_file=policy,
                                      expected_scope='a' * 64)
                if new_scope is None:
                    self.assertIn('Сохранить маршрут', published_summary(
                        self.source, path, self.now(), expected=revised, protect_file=policy))
        finally:
            path.write_bytes(original)
        with patch('socket.socket', side_effect=AssertionError), patch('subprocess.Popen', side_effect=AssertionError):
            page = download()
        self.assertNotIn('untrusted', page)
        self.assertIn('Сохранить маршрут — 1', page)
        self.assertIn('Проверить вручную — 1', page)
        self.assertNotIn('login.first.example.com', page)
        for item in (policy, folder/'progress.json', folder/'batch-01.json', path):
            raw = item.read_bytes()
            item.write_bytes(raw + (b'\nsecond.example.com' if item == policy else b' '))
            with self.assertRaises(ValueError):
                download()
            item.write_bytes(raw)
        self.elapsed += 86401
        self.assertNotIn(label, queue_status(path, fp, self.now(), allow_summary=True))
        with self.assertRaises(ValueError):
            download()

    def test_part_decisions_keep_nonadjacent_conflicts_and_recheck_other_hashes(self):
        import hashlib
        import audit_report
        from audit_queue import published_summary
        self.groups.append('third')
        self.snapshot['groups'].append(dict(name='third', entries=['first.example.com'], routes=[], excluded_entries=[]))
        self.save()
        original = self.probe
        def inconsistent(*args, **kwargs):
            item = original(*args, **kwargs)
            if len(self.calls) > 6:
                item['observations'][0]['attempts'][0]['http_status'] = 403
            return item
        self.probe = inconsistent
        result = self.job(self.job()['digest'])
        self.assertEqual(result['outcome'], 'reports_complete')
        folder = self.root / result['folder']
        path = self.root / 'queue-status.json'
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        def selected():
            return published_summary(self.source,path,self.now(),expected=digest,part=3)
        with patch('audit_report.collect', wraps=audit_report.collect) as render:
            batch, _, _, total, _ = selected()
            self.assertEqual(total,3)
            self.assertEqual(batch['source_group'],'third')
            self.assertEqual(batch['states']['first.example.com'],'conflict')
            self.assertEqual([p.name for p in render.call_args.args[1]],['batch-01.json','batch-03.json'])
        collect = audit_report.collect
        def replace_unrelated(*args,**kwargs):
            output = collect(*args,**kwargs)
            (folder/'batch-02.json').write_bytes(b'{}')
            return output
        with patch('audit_report.collect',side_effect=replace_unrelated),self.assertRaises(ValueError):
            selected()

    def test_preview_and_serial_scheduled_run(self):
        preview = self.job()
        self.assertEqual(preview['maximum_comparisons'], 6)
        self.assertEqual(preview['next_planned_local'], (self.time + timedelta(days=1)).isoformat())
        self.assertIsNone(self.job(manual=True)['next_planned_local'])
        self.assertEqual(preview['ideal_full_pass_seconds'], 1200)
        self.assertEqual(list(self.root.iterdir()), [self.source])
        self.assertEqual(self.calls, [])
        result = self.job(preview['digest'])
        self.assertEqual(self.elapsed, preview['ideal_full_pass_seconds'])
        self.assertEqual(result['outcome'], 'reports_complete')
        self.assertEqual(result['completed_rows'], 2)
        self.assertEqual(self.calls, ['first.example.com'] * 3 + ['second.example.com'] * 3)
        html = (self.root / result['folder'] / 'report.html').read_text(encoding='utf-8')
        for name in self.calls:
            self.assertIn(name, html)
        self.elapsed = 10
        self.assertEqual(self.job(preview['digest'])['action'], 'wait')
        self.assertEqual(len(self.calls), 6)

    def test_changed_plan_or_mode_cannot_start(self):
        digest = self.job()['digest']
        with self.assertRaises(ValueError):
            self.job(digest, manual=True)
        self.groups.reverse()
        with self.assertRaises(ValueError):
            self.job(digest)
        self.assertFalse(self.calls)

    def interrupted(self, count):
        return self.job(self.job()['digest'], cancelled=lambda: len(self.calls) >= count)['folder']

    def test_round_recovery_after_worker_crash(self):
        from dashboard import queue_status
        opts = dict(manual=True, save_rounds=True)
        digest = self.job(**opts)['digest']
        with self.assertRaises(ValueError):
            self.job(digest, manual=True)
        def crash(*args, **kwargs):
            save = kwargs['checkpoint']
            def checkpoint(data):
                save(data)
                if data['source_group'] == 'second' and data['checkpoint_round'] == 2:
                    raise RuntimeError('simulated shutdown')
            kwargs['checkpoint'] = checkpoint
            return self.worker(*args, **kwargs)
        with self.assertRaisesRegex(RuntimeError, 'simulated shutdown'):
            self.job(digest, worker=crash, **opts)
        path = self.root / 'queue-status.json'
        status = json.loads(path.read_bytes())
        self.assertIn('сохранено раундов — 2 из 3', queue_status(path, status['snapshot'], self.now()))
        folder = self.root / status['folder']
        self.assertFalse(list(folder.glob('round-01-*')))
        self.assertEqual(len(self.calls), 5)
        opts.update(resume=folder.name)
        preview = self.job(**opts)
        self.assertEqual((preview['reuse_rows'], preview['reuse_samples']), (1, 2))
        recovered = self.job(preview['digest'], **opts)
        self.assertEqual(recovered['outcome'], 'reports_complete')
        self.assertEqual(self.calls, ['first.example.com'] * 3 + ['second.example.com'] * 3)
        self.assertFalse(list((self.root / recovered['folder']).glob('round-*')))
        self.assertNotIn('saved_round', json.loads(path.read_bytes()))
        sample = folder / 'round-02-2.json'
        sample.write_bytes(sample.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'round changed'):
            self.job(preview['digest'], **opts)
        self.assertEqual(len(self.calls), 6)

    def test_resume_reuses_full_and_partial_results(self):
        prior = self.interrupted(4)
        original = (self.root / prior / 'batch-02.json').read_bytes()
        plan = self.job(manual=True, resume=prior)
        self.assertEqual((plan['reuse_rows'], plan['reuse_samples']), (1, 1))
        self.assertEqual(len(self.calls), 4)
        final = self.job(plan['digest'], manual=True, resume=prior)
        self.assertEqual(final['outcome'], 'reports_complete')
        self.assertNotEqual(prior, final['folder'])
        self.assertEqual((self.root / prior / 'batch-02.json').read_bytes(), original)
        self.assertEqual(self.calls, ['first.example.com']*3 + ['second.example.com']*3)
        self.assertTrue((self.root / final['folder'] / 'report.html').exists())
        with self.assertRaises(ValueError):
            self.job(manual=True, resume=final['folder'])

    def test_second_pause_during_copy_preserves_unfinished_batch(self):
        prior = self.interrupted(4)
        plan = self.job(manual=True, resume=prior)
        def copied():
            return any(path.parent.name != prior for path in self.root.glob('audit-*/batch-01.json'))
        paused = self.job(plan['digest'], manual=True, resume=prior, cancelled=copied)
        self.assertEqual(paused['outcome'], 'stopped')
        self.assertEqual(paused['folder'], prior)
        status = json.loads((self.root / 'queue-status.json').read_bytes())
        self.assertTrue(status['checkpoint'])
        self.assertEqual(status['folder'], prior)
        self.assertEqual(list(self.root.glob('audit-*/')), [self.root / prior])
        self.assertEqual(len(self.calls), 4)
        final = self.job(plan['digest'], manual=True, resume=status['folder'])
        self.assertEqual(final['outcome'], 'reports_complete')
        self.assertEqual(len(self.calls), 6)

    def test_resume_blocks_mismatch_and_old_data(self):
        prior = self.interrupted(2)
        for name in ('../' + prior, str(self.root / prior)):
            with self.assertRaises(ValueError):
                self.job(manual=True, resume=name)
        with self.assertRaises(ValueError):
            self.job(resume=prior)
        self.groups.reverse()
        with self.assertRaises(ValueError):
            self.job(manual=True, resume=prior)
        self.groups.reverse()
        self.elapsed += 86401
        with self.assertRaises(ValueError):
            self.job(manual=True, resume=prior)
        self.assertEqual(len(self.calls), 2)

    def test_resume_revalidates_after_confirmation(self):
        prior = self.interrupted(2)
        plan = self.job(manual=True, resume=prior)
        def edited(*args, **kwargs):
            path = self.root / prior / 'batch-01.json'
            path.write_bytes(path.read_bytes() + b' ')
            return 'confirm'
        with patch('confirm_change.require_operator'), patch('confirm_change.prompt', side_effect=edited):
            with self.assertRaises(ValueError):
                self.job(plan['digest'], manual=True, resume=prior, browser_confirm=True)
        self.assertEqual(len(self.calls), 2)

    def test_large_plan_estimate_and_capacity(self):
        sizes = [299, 275, 19]
        self.groups = ['one', 'two', 'three']
        self.snapshot['groups'] = [
            dict(name=key, entries=[f'site-{key}-{n}.example.org' for n in range(size)],
                 routes=[], excluded_entries=[]) for key, size in zip(self.groups, sizes)]
        self.save()
        plan = self.job()
        self.assertEqual(len(plan['batches']), 21)
        self.assertEqual(plan['rows'], 593)
        self.assertEqual(plan['maximum_comparisons'], 1779)
        self.assertEqual(plan['ideal_full_pass_seconds'], 13744)
        self.snapshot['groups'][0]['entries'] = [f'site-{n}.example.org' for n in range(961)]
        self.save()
        with self.assertRaises(ValueError):
            self.job()
        self.assertFalse(self.calls)

    @patch('audit_queue.print_progress')
    def test_live_round_progress_is_bounded_and_contains_no_domains(self, printed):
        from dashboard import queue_status
        path = self.root / 'queue-status.json'
        self.snapshot['groups'][0]['entries'] = [f'site{i}.example' for i in range(30)]
        self.save()
        plan = self.job(manual=True)
        fp = plan['job']['snapshot']
        seen = []
        def watch(plan, first, second, **kwargs):
            def sleep(seconds):
                self.elapsed += seconds
                raw = path.read_bytes()
                if not seen or raw != seen[-1]:
                    seen.append(raw)
                    self.assertLessEqual(len(raw), 1024)
                    self.assertNotIn(b'example', raw)
                    page = queue_status(path, fp, self.now())
                    self.assertIn('Ручной запуск', page)
                    self.assertIn('Раунд', page)
                    if json.loads(raw)['sample'].get('between'):
                        self.assertIn('пяти минут', page)
                        self.assertNotIn('сохранено раундов', page)
            return run(plan, first, second, probe=self.probe, clock=lambda: self.elapsed,
                       sleep=sleep, utcnow=self.now, **kwargs)
        result = self.job(plan['digest'], manual=True, worker=watch)
        self.assertEqual(result['outcome'], 'reports_complete')
        self.assertEqual(printed.call_count, 93)
        self.assertLessEqual(len(seen), 10)
        self.assertNotIn('sample', json.loads(path.read_bytes()))
        first = json.loads(seen[0])
        for edit in (dict(round=0), dict(count=True), dict(recorded=91), dict(failed=-1),
                     dict(between='yes'), dict(round=3, between=True)):
            path.write_text(json.dumps(dict(first, sample=dict(first['sample'], **edit))))
            self.assertIn('Нет данных', queue_status(path, fp, self.now()))

    def test_panel_shows_only_matching_progress(self):
        from dashboard import queue_status
        path = self.root / 'queue-status.json'
        digest = self.job()['digest']
        fingerprint = self.job()['job']['snapshot']
        def watch(*args, **kwargs):
            page = queue_status(path, fingerprint, self.now())
            self.assertIn('Начата проверка', page)
            self.assertIn('Давно нет', queue_status(path, fingerprint, self.now() + timedelta(hours=1)))
            return self.worker(*args, **kwargs)
        result = self.job(digest, worker=watch)
        page = queue_status(path, fingerprint, self.now())
        self.assertIn('Проверка завершена', page)
        self.assertIn('Запуск по расписанию', page)
        self.assertIn('100%', page)
        self.assertIn(result['folder'], page)
        self.assertNotIn('--resume', page)
        original = json.loads(path.read_text())
        self.assertTrue(original['checkpoint'])
        path.write_text(json.dumps(dict(original, state='stopped')))
        self.assertIn('--resume ' + result['folder'], queue_status(path, fingerprint, self.now()))
        for folder in ('../etc', 'audit-<script>', 'audit-a/b', None):
            path.write_text(json.dumps(dict(original, folder=folder)))
            self.assertIn('Нет данных', queue_status(path, fingerprint, self.now()))
        path.write_text(json.dumps(original))
        self.assertIn('report.html', page)
        self.assertNotIn('example.com', path.read_text())
        self.assertIn('Нет данных', queue_status(path, 'x', self.now()))
        path.write_text(json.dumps(dict(json.loads(path.read_text()), completed=0)))
        self.assertIn('Нет данных', queue_status(path, fingerprint, self.now()))

    def test_exception_publishes_no_diagnostics(self):
        def failure(*args, **kwargs):
            raise RuntimeError('private diagnostic')
        with self.assertRaises(RuntimeError):
            self.job(self.job()['digest'], worker=failure)
        saved = (self.root / 'queue-status.json').read_text()
        self.assertIn('failed', saved)
        self.assertNotIn('diagnostic', saved)

    def test_stop_after_first_batch(self):
        def stop(*args, **kwargs):
            result = self.worker(*args, **kwargs)
            (self.root / 'STOP').touch()
            return result
        result = self.job(self.job()['digest'], worker=stop)
        self.assertEqual(result['outcome'], 'stopped')
        self.assertTrue(result['summary_available'])
        page = (self.root / result['folder'] / 'report.html').read_text(encoding='utf-8')
        self.assertIn('Проверка остановлена.', page)
        self.assertIn('1 из 2 записей', page)
        self.assertEqual(len(self.calls), 3)

    def test_dashboard_marker_during_first_batch(self):
        marker = self.root / ('pause-' + 'e' * 32)
        digest = self.job(manual=True)['digest']
        original = self.probe
        def interrupt(*args, **kwargs):
            marker.touch()
            return original(*args, **kwargs)
        self.probe = interrupt
        result = self.job(digest, manual=True, stop_file=marker)
        self.assertEqual(result['outcome'], 'interrupted')
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(result['summary_available'])
        self.assertEqual(self.job(digest, manual=True, stop_file=marker)['outcome'], 'stopped')
        self.assertEqual(len(self.calls), 1)
        with self.assertRaises(ValueError):
            self.job(digest, manual=True, stop_file=self.root / 'wrong')

    def test_cooperative_shutdown_persists_partial_report(self):
        result = self.job(self.job()['digest'], cancelled=lambda: len(self.calls) >= 2)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(result['outcome'], 'interrupted')
        self.assertTrue(result['summary_available'])
        self.assertFalse((self.root / result['folder'] / 'batch-02.json').exists())

    def test_changed_source_between_batches(self):
        def change(*args, **kwargs):
            result = self.worker(*args, **kwargs)
            self.snapshot['groups'][1]['entries'] = ['other.example.com']
            self.save()
            return result
        result = self.job(self.job()['digest'], worker=change)
        self.assertEqual(result['outcome'], 'snapshot_changed')
        self.assertEqual(len(self.calls), 3)

    def test_edit_to_earlier_report_blocks_publication(self):
        def tamper(plan, *args, **kwargs):
            if plan['group'] == 'second':
                first = next(self.root.glob('audit-*/batch-01.json'))
                first.write_bytes(first.read_bytes() + b' ')
            return self.worker(plan, *args, **kwargs)
        with self.assertRaisesRegex(ValueError, 'report changed'):
            self.job(self.job()['digest'], worker=tamper)
        self.assertFalse(list(self.root.glob('audit-*/report.html')))
        self.assertEqual(json.loads((self.root / 'queue-status.json').read_text())['state'], 'failed')

    def test_manual_when_off_and_busy(self):
        self.schedule = Schedule()
        digest = self.job(manual=True)['digest']
        with exclusive_run(self.root):
            self.assertEqual(self.job(digest, manual=True)['action'], 'busy')
        self.assertFalse(self.calls)
        self.assertEqual(self.job(digest, manual=True)['outcome'], 'reports_complete')

    def test_429_defers_duplicates_but_other_groups_complete(self):
        from audit_queue import rebuild_summary
        self.snapshot['groups'][1]['entries'].append('first.example.com')
        self.save()
        original = self.probe
        def limited(*args, **kwargs):
            item = original(*args, **kwargs)
            if item['domain'] == 'first.example.com':
                item['observations'][0]['attempts'][0]['http_status'] = 429
                item['observations'][1] = dict(interface='vpn', error='RateLimited')
                item['egress_distinct'] = None
            return item
        self.probe = limited
        result = self.job(self.job()['digest'])
        self.assertEqual(self.calls, ['first.example.com'] + ['second.example.com']*3)
        self.assertEqual(result['outcome'], 'reports_complete')
        self.assertEqual(result['rate_limited_domains'], 1)
        from dashboard import queue_status
        self.assertIn('Ограничили частоту', queue_status(self.root/'queue-status.json',result['job']['snapshot'],self.now()))
        self.assertEqual(result['inconclusive_rows'], 2)
        folder = self.root / result['folder']
        html = (folder/'report.html').read_text(encoding='utf8')
        self.assertIn('Проверить позже — 2', html)
        self.assertNotIn('Результаты расходятся', html)
        self.assertNotIn('first.example.com', json.dumps(result))
        recovered = self.root/'rebuilt.html'
        rebuild_summary(self.source,self.root,self.groups,'wan','vpn',folder.name,recovered,self.now())
        self.assertIn('Проверить позже — 2', recovered.read_text(encoding='utf8'))

    def test_rate_limit_survives_manual_continuation(self):
        original = self.probe
        self.snapshot['groups'][1]['entries'] = ['first.example.com']
        self.save()
        def limited(*args, **kwargs):
            item = original(*args, **kwargs)
            item['observations'][0]['attempts'][0]['http_status'] = 429
            return item
        self.probe = limited
        def stop(*args, **kwargs):
            report = self.worker(*args, **kwargs)
            (self.root/'STOP').touch()
            return report
        result = self.job(self.job()['digest'], worker=stop)
        self.assertEqual(result['outcome'], 'stopped')
        (self.root/'STOP').unlink()
        opts = dict(manual=True,resume=result['folder'])
        preview = self.job(**opts)
        self.assertEqual(preview['recorded_in_complete_parts'],1)
        retry = self.job(preview['digest'], **opts)
        self.assertEqual(retry['outcome'],'reports_complete')
        self.assertEqual(self.calls,['first.example.com'])

    def test_rate_limit_does_not_hide_unstable_egress(self):
        original = self.probe
        def loss(*args, **kwargs):
            item = original(*args, **kwargs)
            item['observations'][0]['attempts'][0]['http_status'] = 429
            item['observations'][0]['egress_stable'] = False
            item['observations'][1] = dict(interface='vpn', error='RateLimited')
            item['egress_distinct'] = None
            return item
        self.probe = loss
        result = self.job(self.job()['digest'])
        self.assertEqual(result['outcome'], 'paths_unverified')
        from dashboard import queue_status
        page = queue_status(self.root/'queue-status.json',result['job']['snapshot'],self.now())
        self.assertIn('Отложите проверку',page)
        self.assertNotIn('--resume',page)
        with self.assertRaises(ValueError):
            self.job(manual=True, resume=result['folder'])
        self.assertEqual(len(self.calls), 1)

    def test_loss_of_distinct_paths(self):
        original = self.probe
        self.probe = lambda *a, **k: dict(original(*a, **k), egress_distinct=False)
        result = self.job(self.job()['digest'])
        self.assertEqual(result['outcome'], 'paths_unverified')
        self.assertEqual(len(self.calls), 1)
        opts = dict(manual=True, resume=result['folder'])
        preview = self.job(**opts)
        self.assertEqual(preview['restart_batch'], 1)
        self.assertEqual(preview['reuse_rows'], 0)
        self.assertEqual(len(self.calls), 1)
        with self.assertRaises(ValueError):
            self.job(self.job(manual=True)['digest'], **opts)
        retry = self.job(preview['digest'], **opts)
        self.assertEqual(retry['outcome'], 'paths_unverified')
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(retry['completed_rows'], 0)

    def test_second_batch_vpn_failure_discards_only_unsafe_batch(self):
        from dashboard import queue_status
        original = self.probe
        def loss(*args, **kwargs):
            item = original(*args, **kwargs)
            if len(self.calls) == 5:
                item['egress_distinct'] = False
            return item
        self.probe = loss
        result = self.job(self.job()['digest'])
        self.assertEqual(result['outcome'], 'paths_unverified')
        self.assertEqual(len(self.calls), 5)
        page = queue_status(self.root / 'queue-status.json', result['job']['snapshot'], self.now())
        self.assertIn('--now --resume ' + result['folder'], page)
        options = dict(manual=True, resume=result['folder'])
        plan = self.job(**options)
        self.assertEqual((plan['restart_batch'], plan['reuse_rows'], plan['reuse_samples']), (2, 1, 0))
        self.assertEqual(len(self.calls), 5)
        self.probe = original
        retry = self.job(plan['digest'], **options)
        self.assertEqual(retry['outcome'], 'reports_complete')
        self.assertEqual(self.calls, ['first.example.com'] * 3 + ['second.example.com'] * 5)
        prior = self.root / result['folder']
        current = self.root / retry['folder']
        self.assertNotEqual(prior, current)
        self.assertEqual((prior/'batch-01.json').read_bytes(), (current/'batch-01.json').read_bytes())
        self.assertEqual(json.loads((prior/'batch-02.json').read_bytes())['reason'], 'paths_unverified')

    def test_redirect_kept_for_review_without_losing_next_group(self):
        original = self.probe
        def redirect(name, *args, **kwargs):
            item = original(name, *args, **kwargs)
            if name.startswith('first.'):
                item['observations'][0]['attempts'][0]['http_status'] = 301
            return item
        self.probe = redirect
        result = self.job(self.job()['digest'])
        self.assertEqual(result['outcome'], 'reports_complete')
        self.assertEqual(result['inconclusive_rows'], 1)
        self.assertEqual(len(self.calls), 6)

    def test_storage_and_stop_guards(self):
        digest = self.job(manual=True)['digest']
        marker = self.root / 'STOP'
        marker.touch()
        self.assertEqual(self.job(digest, manual=True)['outcome'], 'stopped')
        self.assertFalse(list(self.root.glob('audit-*/')))
        marker.unlink()
        with patch('audit_queue.shutil.disk_usage') as usage:
            usage.return_value.free = 1024
            self.assertEqual(self.job(digest, manual=True)['outcome'], 'low_disk_space')
        for index in range(32):
            (self.root / f'audit-{index}').mkdir()
        self.assertEqual(self.job(digest, manual=True)['outcome'], 'archive_full')
        self.assertFalse(self.calls)
