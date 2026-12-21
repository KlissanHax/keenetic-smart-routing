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
from audit_session import AuditSession, panel
from audit_queue import execute
from dashboard import schedule_preview
from maintenance_scan import run


class SessionTests(unittest.TestCase):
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

    def session(self, timed=False):
        session = AuditSession(self.source, self.root, ['vpn'], 'wan', 'vpn',
                               calendar=self.calendar if timed else None, clock=lambda: self.now)
        session.arm(session.digest)
        self.addCleanup(session.close)
        return session

    def test_preview_cli_does_not_open_a_panel_or_write(self):
        path = Path(__file__).resolve().parents[1] / 'dashboard.py'
        before = set(self.root.iterdir())
        cmd = [sys.executable, '-B', str(path), 'queue.json', '--inventory-full', str(self.source),
               '--sequence-group', 'vpn', '--audit-session', str(self.root), 'wan', 'vpn']
        result = subprocess.run(cmd, capture_output=True, timeout=15, check=True)
        self.assertEqual(json.loads(result.stdout), self.session().preview())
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
