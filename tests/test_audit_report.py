import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from audit_report import export
from demo_dashboard import demo_files


class AuditReportTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.now = datetime.now(timezone.utc)
        self.snapshot, self.report = demo_files(Path(work.name), self.now)
        self.out = Path(work.name) / 'summary.html'

    def test_summary_is_read_only_and_excludes_addresses(self):
        with patch('socket.socket', side_effect=AssertionError), patch('subprocess.Popen', side_effect=AssertionError):
            export(self.snapshot, self.report, self.out, self.now)
        page = self.out.read_text(encoding='utf-8')
        for label in ('Проверить вручную · 1', 'Оставить в VPN · 1', 'Проверить позже · 1'):
            self.assertIn(label, page)
        for hidden in ('<script', '<form', '1.1.1.1', 'demo-2', 'direct.example.ru'):
            self.assertNotIn(hidden, page)
        with self.assertRaises(FileExistsError):
            export(self.snapshot, self.report, self.out, self.now)

    def test_stale_or_changed_inputs_never_publish(self):
        with self.assertRaises(ValueError):
            export(self.snapshot, self.report, self.out, self.now + timedelta(days=2))
        data = json.loads(self.snapshot.read_text(encoding='utf-8'))
        data['groups'][0]['entries'].append('other.example')
        self.snapshot.write_text(json.dumps(data), encoding='utf-8')
        with self.assertRaises(ValueError):
            export(self.snapshot, self.report, self.out, self.now)
        self.assertFalse(self.out.exists())
