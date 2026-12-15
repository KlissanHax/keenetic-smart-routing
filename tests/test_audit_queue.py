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

    def job(self, expected=None, manual=False, worker=None):
        return execute(self.source, self.root, self.groups, 'wan', 'vpn', self.schedule,
                       manual=manual, expected=expected, clock=self.now, worker=worker or self.worker)

    def test_preview_and_serial_scheduled_run(self):
        preview = self.job()
        self.assertEqual(preview['maximum_comparisons'], 6)
        self.assertEqual(list(self.root.iterdir()), [self.source])
        self.assertEqual(self.calls, [])
        result = self.job(preview['digest'])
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

    def test_changed_source_between_batches(self):
        def change(*args, **kwargs):
            result = self.worker(*args, **kwargs)
            self.snapshot['groups'][1]['entries'] = ['other.example.com']
            self.save()
            return result
        result = self.job(self.job()['digest'], worker=change)
        self.assertEqual(result['outcome'], 'snapshot_changed')
        self.assertEqual(len(self.calls), 3)

    def test_manual_when_off_and_busy(self):
        self.schedule = Schedule()
        digest = self.job(manual=True)['digest']
        with exclusive_run(self.root):
            self.assertEqual(self.job(digest, manual=True)['action'], 'busy')
        self.assertFalse(self.calls)
        self.assertEqual(self.job(digest, manual=True)['outcome'], 'reports_complete')

    def test_loss_of_distinct_paths(self):
        original = self.probe
        self.probe = lambda *a, **k: dict(original(*a, **k), egress_distinct=False)
        result = self.job(self.job()['digest'])
        self.assertEqual(result['outcome'], 'paths_unverified')
        self.assertEqual(len(self.calls), 1)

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
