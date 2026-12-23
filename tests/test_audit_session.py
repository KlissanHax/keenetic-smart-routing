from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from audit_schedule import exclusive_run
from audit_session import AuditSession, BindingUnavailable, panel, validate_interfaces
from audit_queue import execute
from dashboard import schedule_preview
from maintenance_scan import run


class SessionTests(unittest.TestCase):
    def test_preflight_requires_both_bindings_and_addresses(self):
        for bound, ready in ((True, False), (False, True), (False, False)):
            with patch('audit_session.binding_check', return_value=dict(
                    both_bindings_verified=bound, ready_for_comparison=ready)), self.assertRaises(BindingUnavailable):
                validate_interfaces('wan', 'vpn')
        with patch('audit_session.binding_check', return_value=dict(
                binding_in_order=['permission_denied', 'permission_denied'],
                both_bindings_verified=False, ready_for_comparison=False)):
            with self.assertRaisesRegex(BindingUnavailable, 'Ядро не разрешило'):
                validate_interfaces('wan', 'vpn')

    def test_expired_binding_helper_is_reported_without_starting_a_probe(self):
        endpoint = self.root / 'helper.sock'
        session = AuditSession(self.source, self.root, ['vpn'], 'wan', 'vpn',
                               clock=lambda: self.now, binding_socket=endpoint)
        self.addCleanup(session.close)
        self.assertEqual(session.preview()['binding_socket'], str(endpoint))
        self.assertNotEqual(session.digest, self.session().digest)
        session.arm(session.digest)
        session.start()
        session.thread.join(3)
        self.assertEqual(session.view()[0], 'binding_lost')
        self.assertIn('помощник привязки больше недоступен', panel(session, session.manual['job']['snapshot']))
        self.assertFalse(self.calls)
    def test_lost_interface_stops_before_next_measurement(self):
        session = self.session()
        self.assertTrue(session.request('run', 0))
        def verify(*args):
            if self.calls:
                raise BindingUnavailable()
        with patch('audit_session.validate_interfaces', side_effect=verify), \
                patch('audit_session.time.monotonic', side_effect=lambda: self.now.timestamp()):
            self.assertFalse(session.tick())
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(session.view()[0], 'binding_lost')
        self.assertIn('нет IPv4', panel(session, session.manual['job']['snapshot']))
        self.assertFalse(session.request('run', session.view()[1]))
        status = json.loads((self.root / 'queue-status.json').read_bytes())
        self.assertEqual(status['state'], 'interrupted')
        self.assertTrue(status['checkpoint'])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.root.chmod(0o700)
        self.source = self.root / 'snapshot.json'
        self.now = datetime(2026, 12, 31, 2, 59, tzinfo=timezone.utc)
        self.source.write_text(json.dumps(dict(created_at=self.now.isoformat(), network_changes=False,
            groups=[dict(name='vpn', entries=['example.com', 'skip.ru'], excluded_entries=[], routes=[])])))
        self.calendar = self.root / 'calendar.json'
        self.calendar.write_text(schedule_preview('frequency=daily', self.now, download=True))
        self.calls = []
        for module in ('maintenance_scan', 'audit_queue', 'audit_session'):
            mock = patch(module + '.validate_interfaces')
            mock.start()
            self.addCleanup(mock.stop)
        # All active paths in this suite use fake time and two synthetic egress observations.
        def fake(*args, **kwargs):
            return execute(*args, **kwargs, worker=self.worker)
        mock = patch('audit_session.execute', side_effect=fake)
        mock.start()
        self.addCleanup(mock.stop)

    def worker(self, plan, first, second, **options):
        def probe(name, *args, **kwargs):
            self.calls.append(name)
            return dict(domain=name, started_at=self.now.isoformat(), target_address='8.8.8.8',
                        automatic_route_change=False, egress_distinct=True,
                        observations=[dict(interface=i, egress_stable=True, attempts=[dict(http_status=200)])
                                      for i in [first, second]])
        def sleep(seconds):
            self.now += timedelta(seconds=seconds)
        return run(plan, first, second, **options, probe=probe, sleep=sleep,
                   clock=lambda: self.now.timestamp(), utcnow=lambda: self.now)

    def session(self, timed=False, controls=None):
        session = AuditSession(self.source, self.root, ['vpn'], 'wan', 'vpn',
                               calendar=self.calendar if timed else None, clock=lambda: self.now, controls=controls)
        session.arm(session.digest)
        self.addCleanup(session.close)
        return session

    def test_domain_checks_require_explicit_plan_and_separate_reference(self):
        manual = self.session()
        active = self.session(controls=('ref.example', 'home'))
        self.assertFalse(manual.request('site', 0, 'example.org'))
        self.assertNotEqual(manual.digest, active.digest)
        for name in ('foo.ru', 'test.onion', '127.0.0.1', 'a.ref.example', 'host.lan', 'https://x.example'):
            self.assertFalse(active.request('site', 0, name))
        self.assertTrue(active.request('site', 0, 'EXAMPLE.org.'))
        self.assertFalse(active.request('run', 1))
        self.assertTrue(active.request('stop', 1))
        self.assertFalse(active.tick())
        self.assertFalse(list(self.root.glob('site-*.json')))

    def check_site(self, responses, control=200, name='news.example', action='site'):
        from confirmation_runner import run_controlled
        s = self.session(controls=('ref.example', 'home'))
        def fake_probe(name, first, second, *, cancelled):
            self.assertFalse(cancelled())
            reference = name == 'ref.example'
            self.calls.append(name)
            direct = control if reference else responses.pop(0)
            attempt = dict(error=direct) if isinstance(direct, str) else dict(http_status=direct)
            return dict(domain=name, started_at=self.now.isoformat(), automatic_route_change=False,
                        target_address='1.1.1.1' if reference else '8.8.8.8', egress_distinct=True,
                        observations=[dict(interface=first, egress_stable=True, attempts=[attempt]),
                                      dict(interface=second, egress_stable=True, attempts=[dict(http_status=200)])])
        def fake_run(*args, **kwargs):
            def wait(seconds):
                page = panel(s, s.manual['job']['snapshot'])
                self.assertIn('Следующий замер не раньше', page)
                self.assertNotIn('Можно рассмотреть', page)
                self.now += timedelta(seconds=seconds)
            kwargs.update(sleep=wait, clock=lambda: self.now.timestamp())
            return run_controlled(*args, **kwargs)
        with patch('domain_session.run_controlled', side_effect=fake_run), \
                patch('domain_session.bounded_measure', side_effect=fake_probe), \
                patch('confirmation_runner.validate_interfaces'):
            self.assertTrue(s.request(action, 0, name))
            self.assertTrue(s.tick())
        self.assertEqual(s.view()[0], 'site_complete')
        data = json.loads((self.root/s.site_result['filename']).read_bytes())
        self.assertFalse(data['network_changes'])
        self.assertFalse(data['automatically_approved'])
        self.assertFalse(s.request('site', s.view()[1], name))
        self.assertFalse((self.root / 'queue-status.json').exists())
        return s

    def test_removal_recheck_uses_controls_in_every_successful_round(self):
        s = self.check_site([200] * 3, action='recovery')
        self.assertEqual(self.calls, ['news.example', 'ref.example'] * 3)
        self.assertEqual(s.site_result['reason'], 'recovery_review')
        data = json.loads((self.root / s.site_result['filename']).read_bytes())
        self.assertEqual(data['purpose'], 'recovery')
        self.assertFalse(data['automatically_approved'])
        self.assertIn('перед исключением', panel(s, s.manual['job']['snapshot']))

        s = self.check_site([200, 'TimeoutError'], action='recovery')
        self.assertEqual(s.site_result['reason'], 'recovery_incomplete')
        self.assertEqual(s.site_result['targets'], 2)

    def test_single_site_requires_stable_difference_and_controls(self):
        s = self.check_site(['TimeoutError'] * 3)
        self.assertEqual(self.calls, ['news.example', 'ref.example'] * 3)
        self.assertEqual(s.site_result['reason'], 'review')
        fp = s.manual['job']['snapshot']
        page = panel(s, fp)
        self.assertIn('Можно рассмотреть', page)
        self.assertIn('Сверьте результат до', page)
        self.assertIn('Сайт · раунд 3', page)
        self.assertIn('Контроль · раунд 3', page)
        self.assertIn('ответа не дождались', page)
        self.assertNotIn('8.8.8.8', page)
        self.assertNotIn('1.1.1.1', page)
        self.assertNotIn('TimeoutError', page)
        self.now += timedelta(minutes=11)
        self.assertIn('Срок проверки', panel(s, fp))
        self.assertTrue(s.request('site', s.view()[1], 'news.example'))
        self.assertNotIn('Последняя проверка одного домена', panel(s, fp))

    def test_service_root_success_does_not_claim_voice_is_available(self):
        s = self.check_site([200], name='discord.com')
        page = panel(s, s.manual['job']['snapshot'])
        self.assertEqual(self.calls, ['discord.com'])
        self.assertIn('вход в голосовой канал', page)
        self.assertNotIn('Добавление в VPN пока не нужно', page)

    def test_site_archive_can_fill_after_confirmation_without_losing_calendar(self):
        session = self.session(timed=True, controls=('ref.example', 'home'))
        self.assertTrue(session.request('site', 0, 'news.example'))
        for index in range(32):
            (self.root / f'site-{index}.json').write_bytes(b'old')
        with patch('domain_session.bounded_measure', side_effect=AssertionError):
            self.assertTrue(session.tick())
        self.assertEqual(session.view()[0], 'site_full')
        self.assertIn('32 отчёта', panel(session, session.manual['job']['snapshot']))
        self.assertFalse(session.request('site', session.view()[1], 'news.example'))
        self.now += timedelta(minutes=1)
        self.assertTrue(session.tick())
        self.assertEqual(session.view()[0], 'complete')
        self.assertEqual(self.calls, ['example.com'] * 3)
        self.assertEqual([p.read_bytes() for p in self.root.glob('site-*.json')], [b'old'] * 32)
        (self.root / 'site-0.json').rename(self.root / 'archived.json')
        self.assertTrue(session.request('site', session.view()[1], 'news.example'))

    def test_full_list_archive_skips_slot_and_preserves_previous_report(self):
        session = self.session(timed=True)
        self.assertTrue(session.request('run', 0))
        self.assertTrue(session.tick())
        self.assertEqual(len(self.calls), 3)
        status = self.root / 'queue-status.json'
        before = status.read_bytes()
        for index in range(31):
            (self.root / f'audit-old-{index}').mkdir()
        self.assertFalse(session.request('run', session.view()[1]))
        self.now = session.view()[2] + timedelta(seconds=20)
        self.assertTrue(session.tick())
        self.assertEqual(session.view()[0], 'archive_full')
        self.assertEqual(status.read_bytes(), before)
        self.assertEqual(len(self.calls), 3)
        page = panel(session, session.manual['job']['snapshot'])
        self.assertIn('архив отчётов заполнен', page)
        self.assertNotIn('/session-run', page)
        (self.root / 'audit-old-0').rename(self.root / 'stored-old')
        self.assertTrue(session.request('run', session.view()[1]))
        self.assertTrue(session.tick())
        self.assertEqual(len(self.calls), 6)

    def test_site_recovers_or_control_fails_or_denial_is_http(self):
        s = self.check_site(['TimeoutError', 200])
        self.assertEqual(s.site_result['reason'], 'recovered')
        self.assertIn('После сбоя страница снова ответила', panel(s, s.manual['job']['snapshot']))
        self.assertEqual(self.check_site(['TimeoutError'], 503).site_result['reason'], 'control')
        self.assertEqual(self.check_site([403] * 3).site_result['reason'], 'http_policy_review')
        limited = self.check_site([429])
        self.assertEqual(limited.site_result['reason'], 'limited')
        self.now += timedelta(hours=2)
        self.assertFalse(limited.request('site', limited.view()[1], 'news.example'))
        limited = self.check_site(['TimeoutError'], 429)
        self.assertEqual(limited.site_result['reason'], 'reference_limited')
        self.assertFalse(limited.request('site', limited.view()[1], 'another.example'))

    def test_site_already_covered_by_snapshot_cannot_be_proposed(self):
        content = json.loads(self.source.read_bytes())
        content['groups'][0]['entries'].append('news.example')
        self.source.write_text(json.dumps(content))
        s = self.check_site(['TimeoutError'] * 3)
        self.assertEqual(s.site_result['reason'], 'overlap')
        self.assertNotIn('Можно рассмотреть', panel(s, s.manual['job']['snapshot']))

    def test_preview_cli_does_not_open_a_panel_or_write(self):
        path = Path(__file__).resolve().parents[1] / 'dashboard.py'
        before = set(self.root.iterdir())
        cmd = [sys.executable, '-B', str(path), 'queue.json', '--inventory-full', str(self.source),
               '--sequence-group', 'vpn', '--audit-session', str(self.root), 'wan', 'vpn']
        result = subprocess.run(cmd, capture_output=True, timeout=15, check=True)
        self.assertEqual(json.loads(result.stdout), self.session().preview())
        standalone = subprocess.run(cmd[:3] + cmd[4:], capture_output=True, timeout=15, check=True)
        self.assertEqual(json.loads(standalone.stdout), json.loads(result.stdout))
        self.assertEqual(before, set(self.root.iterdir()))
        self.assertEqual(subprocess.run(cmd + ['--enable-session', 'bad'], capture_output=True,
                                        timeout=15).returncode, 2)

    def test_manual_without_schedule_and_no_replay(self):
        s = self.session()
        self.assertTrue(s.tick())
        self.assertEqual(self.calls, [])
        self.assertTrue(s.request('run', 0))
        self.assertFalse(s.request('run', 0))
        self.assertTrue(s.tick())
        self.assertEqual(s.view()[0], 'complete')
        self.assertTrue(s.tick())
        self.assertEqual(self.calls, ['example.com'] * 3)
        self.assertFalse((self.root / 'last-slot.utc').exists())
        self.assertIn('Регулярные проверки отключены', panel(s, s.manual['job']['snapshot']))
        self.assertNotIn('session-run', panel(s, 'old'))

    def test_skipped_minute_and_manual_coincidence(self):
        s = self.session(True)
        self.now += timedelta(minutes=2)
        self.assertTrue(s.tick())
        self.assertFalse(self.calls)
        self.now = self.now.replace(hour=3, minute=0) + timedelta(days=1)
        self.assertTrue(s.request('run', 0))
        self.assertTrue(s.tick())
        self.assertTrue((self.root / 'last-slot.utc').exists())
        self.assertEqual(len(self.calls), 3)
        self.now = self.now.replace(hour=3, minute=0) + timedelta(days=1)
        self.assertTrue(s.tick())
        self.assertEqual(len(self.calls), 6)
        self.assertEqual(json.loads((self.root/'queue-status.json').read_bytes())['mode'], 'scheduled')

    def test_busy_is_not_queued(self):
        s = self.session()
        self.assertTrue(s.request('run', 0))
        with exclusive_run(self.root):
            self.assertTrue(s.tick())
        self.assertEqual(s.view()[0], 'busy')
        self.assertTrue(s.tick())
        self.assertFalse(self.calls)

    def pause_after_one(self, *, timed=False):
        s = self.session(timed)
        if timed:
            self.now += timedelta(minutes=1)
        else:
            self.assertTrue(s.request('run', 0))
        original = self.worker
        def watch(*args, **kwargs):
            def progress(*_):
                self.assertIn('session-pause', panel(s, s.manual['job']['snapshot']))
                self.assertTrue(s.request('pause', s.view()[1]))
            kwargs['progress'] = progress
            return original(*args, **kwargs)
        self.worker = watch
        try:
            self.assertTrue(s.tick())
        finally:
            self.worker = original
        self.assertEqual(self.calls, ['example.com'])
        self.assertEqual(s.view()[0], 'paused')
        self.assertEqual(s.resume_plan['reuse_samples'], 1)
        self.assertIn('session-resume', panel(s, s.manual['job']['snapshot']))
        return s

    def test_calendar_pause_then_resume_uses_only_two_more_samples(self):
        session = self.pause_after_one(timed=True)
        self.assertFalse(session.request('run', session.view()[1]))
        self.assertTrue(session.tick())
        self.assertTrue(session.request('resume', session.view()[1]))
        with exclusive_run(self.root):
            self.assertTrue(session.tick())
        self.assertEqual(session.view()[0], 'paused')
        self.assertTrue(session.request('resume', session.view()[1]))
        self.assertTrue(session.tick())
        self.assertEqual(session.view()[0], 'complete')
        self.assertEqual(len(self.calls), 3)
        self.assertIsNotNone(session.view()[2])

    def test_calendar_minute_skipped_during_pause_is_not_replayed_after_restart(self):
        paused = self.pause_after_one(timed=True)
        next_slot = paused.view()[2]
        self.now = next_slot + timedelta(seconds=20)
        self.assertTrue(paused.tick())
        self.assertEqual((self.root / 'last-slot.utc').read_text(), next_slot.isoformat())
        paused.close()

        restarted = self.session(timed=True)
        self.assertTrue(restarted.tick())
        self.assertEqual(restarted.view()[0], 'ready')
        self.assertEqual(self.calls, ['example.com'])

    def test_resume_rejects_replaced_part_before_sending_requests(self):
        s = self.pause_after_one()
        part = self.root / s.resume_plan['resume'] / 'batch-01.json'
        part.write_bytes(part.read_bytes() + b' ')
        self.assertTrue(s.request('resume', s.view()[1]))
        with self.assertRaises(ValueError):
            s.tick()
        self.assertEqual(len(self.calls), 1)

    def test_stopped_session_never_resumes_a_paused_job(self):
        s = self.pause_after_one()
        previous = s.view()[1]
        self.assertTrue(s.request('stop', previous))
        self.assertFalse(s.request('resume', previous))
        self.assertFalse(s.tick())
        self.assertEqual(s.view()[0], 'stopped')
        self.assertEqual(len(self.calls), 1)

    def test_thread_stops_during_run_and_does_not_start_again(self):
        s = self.session(True)
        started = threading.Event()
        release = threading.Event()
        actual = self.worker
        def blocked(*args, **kwargs):
            started.set()
            release.wait(5)
            return actual(*args, **kwargs)
        self.worker = blocked
        s.start()
        try:
            self.assertTrue(s.request('run', 0))
            self.assertTrue(started.wait(5))
            state, revision, _ = s.view()
            self.assertEqual(state, 'running')
            self.assertFalse(s.request('run', revision))
            self.assertFalse(s.request('stop', 0))
            self.assertTrue(s.request('stop', revision))
        finally:
            release.set()
        s.thread.join(5)
        self.assertFalse(s.thread.is_alive())
        self.assertEqual(s.view()[0], 'stopped')
        self.assertFalse(self.calls)

    def test_changed_schedule_snapshot_and_stop_fail_closed(self):
        for target in (self.calendar, self.source, self.root/'STOP'):
            session = self.session(True)
            old = target.read_bytes() if target.exists() else None
            target.write_bytes(b'{}')
            self.now = self.now.replace(hour=3, minute=0)
            session.start()
            session.thread.join(5)
            self.assertEqual(session.view()[0], 'failed')
            self.assertFalse(self.calls)
            if old is not None:
                target.write_bytes(old)
            self.now -= timedelta(minutes=1)
